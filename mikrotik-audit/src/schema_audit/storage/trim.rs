// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require native discard activity on the formatted disposable disk.

use core::time::Duration;

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::service::Disk;
use tokio::time::Instant;
use tokio::time::sleep;

use super::Client;
use super::CommandCoverage;
use super::CommandExercise;
use super::Error;
use super::Ownership;
use super::Result;
use super::SchemaAuditReport;
use super::call;
use super::evidence;
use super::failed;
use super::filesystem;
use super::owned_pair;
use super::peer_preserved;
use super::read;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;

/// Native trim completes asynchronously; a successful empty reply alone proves nothing.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let path = "/disk/trim";
    let before = read(client, version, ownership, report, commands).await?;
    let (target, peer) = owned_pair(&before, ownership)?;
    let expected_fs = if ownership.legacy { "ext3" } else { "ext4" };
    if filesystem(target, ownership) != Some(expected_fs) {
        return Err(failed(path, "trim requires the selected owned filesystem"));
    }
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| failed(path, "owned target has no ID"))?
        .to_string();
    let raw = match call(client, path, &[("numbers", Some(&id))]).await {
        Ok(raw) => raw,
        Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
            let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
            entry.exercise = CommandExercise::Unavailable(failure(path, &error));
            commands.push(entry);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    if !raw.is_empty() {
        return Err(failed(path, "trim returned unexpected progress rows"));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let after = read(client, version, ownership, report, commands).await?;
        let (trimmed, preserved) = owned_pair(&after, ownership)?;
        if !peer_preserved(target, trimmed) || !peer_preserved(peer, preserved) {
            return Err(failed(path, "trim changed persisted owned filesystem or peer state"));
        }
        if positive_discard(target, trimmed) {
            let mut entry = evidence::<Disk>(path, &raw, CommandExercise::ProbedMutation { assertions: 5 }, 5);
            entry.verified_arguments.insert("numbers".into());
            commands.push(entry);
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(failed(
                path,
                "selected trim produced no positive discard-counter transition",
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// Require both counters to increase, rejecting missing or unchanged preexisting activity.
fn positive_discard(before: &Disk, after: &Disk) -> bool {
    matches!((before.discard_ops, after.discard_ops), (Some(old), Some(new)) if new > old)
        && matches!((before.discard_bytes, after.discard_bytes), (Some(old), Some(new)) if new > old)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discard_requires_both_native_counters_to_increase() {
        let before = super::super::tests::native_rows().remove(0);
        let mut after = before.clone();
        assert!(!positive_discard(&before, &after));
        after.discard_ops = Some(before.discard_ops.unwrap() + 1);
        assert!(!positive_discard(&before, &after));
        after.discard_bytes = Some(before.discard_bytes.unwrap() + 4096);
        assert!(positive_discard(&before, &after));
        after.discard_ops = None;
        assert!(!positive_discard(&before, &after));
    }
}
