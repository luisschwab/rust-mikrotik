// SPDX-License-Identifier: MIT OR Apache-2.0

//! Assert maintenance against the already formatted factory disk and its independent peer.

use mikrotik_types::api::service::Disk;

use super::Client;
use super::CommandCoverage;
use super::CommandExercise;
use super::Ownership;
use super::Result;
use super::SchemaAuditReport;
use super::call;
use super::evidence;
use super::failed;
use super::owned_pair;
use super::peer_preserved;
use super::read;

/// Reset genuinely nonzero counters, then require a selected-disk transition and peer preservation.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    // Legacy guests do not implement this endpoint; their existing native absence evidence remains.
    if ownership.legacy {
        return Ok(());
    }
    let before = read(client, version, ownership, report, commands).await?;
    let (target, peer) = owned_pair(&before, ownership)?;
    if !target.write_ops.is_some_and(|count| count > 0) {
        return Err(failed(
            "/disk/reset-counters",
            "formatting did not establish positive write operations",
        ));
    }
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| failed("/disk/print", "owned target has no ID"))?
        .to_string();
    let raw = call(client, "/disk/reset-counters", &[("numbers", Some(&id))]).await?;
    if !raw.is_empty() {
        return Err(failed(
            "/disk/reset-counters",
            "counter reset returned unexpected data rows",
        ));
    }
    let after = read(client, version, ownership, report, commands).await?;
    let (reset, preserved) = owned_pair(&after, ownership)?;
    check_reset(target, reset, peer, preserved)?;
    let mut entry = evidence::<Disk>(
        "/disk/reset-counters",
        &raw,
        CommandExercise::ProbedMutation { assertions: 5 },
        5,
    );
    entry.verified_arguments.insert("numbers".into());
    commands.push(entry);
    Ok(())
}

/// Require the complete observed counter transition without weakening persisted-state checks.
fn check_reset(target: &Disk, reset: &Disk, peer: &Disk, preserved: &Disk) -> Result<()> {
    if !target.write_ops.is_some_and(|count| count > 0) || !target.write_bytes.is_some_and(|count| count > 0) {
        return Err(failed(
            "/disk/reset-counters",
            "reset precondition lacks positive write counters",
        ));
    }
    if reset.id != target.id || !peer_preserved(target, reset) || !peer_preserved(peer, preserved) {
        return Err(failed(
            "/disk/reset-counters",
            "reset changed persisted owned-disk state",
        ));
    }
    if reset.write_ops != Some(0) || reset.write_bytes != Some(0) {
        return Err(failed("/disk/reset-counters", "nonzero write counters did not reset"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_contract_rejects_empty_counters_and_changes_to_either_filesystem() {
        let rows = super::super::tests::native_rows();
        let target = &rows[0];
        let peer = &rows[1];
        let mut reset = target.clone();
        reset.write_ops = Some(0);
        reset.write_bytes = Some(0);
        assert!(check_reset(target, &reset, peer, peer).is_ok());
        assert!(check_reset(&reset, &reset, peer, peer).is_err());
        reset.write_bytes = Some(1);
        assert!(check_reset(target, &reset, peer, peer).is_err());
        reset.write_bytes = Some(0);
        reset.fs = Some("unknown".into());
        assert!(check_reset(target, &reset, peer, peer).is_err());
        reset = target.clone();
        reset.write_ops = Some(0);
        reset.write_bytes = Some(0);
        let mut changed_peer = peer.clone();
        changed_peer.mounted = Some(true);
        assert!(check_reset(target, &reset, peer, &changed_peer).is_err());
    }
}
