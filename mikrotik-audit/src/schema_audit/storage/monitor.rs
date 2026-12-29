// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded traffic snapshots identify the owned slot and preserve its independent peer.

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::service::DiskTraffic;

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
use super::owned_pair;
use super::peer_preserved;
use super::read;
use super::record;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;

/// Observe a one-shot monitor on exactly one previously identified owned disk.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let before = read(client, version, ownership, report, commands).await?;
    let (target, peer) = owned_pair(&before, ownership)?;
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| failed("/disk/print", "owned target has no ID"))?
        .to_string();
    let path = "/disk/monitor-traffic";
    let raw = match call(client, path, &[("numbers", Some(&id)), ("once", None)]).await {
        Ok(raw) => raw,
        Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
            let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
            entry.exercise = CommandExercise::Unavailable(failure(path, &error));
            commands.push(entry);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let traffic = record::<DiskTraffic>(report, version, path, &raw)?;
    if traffic.len() != 1
        || target.slot.is_none()
        || traffic[0].slot != target.slot
        || traffic[0].read_ops.is_none()
        || traffic[0].write_ops.is_none()
    {
        return Err(failed(
            path,
            "finite monitor did not identify exactly the selected owned slot and counters",
        ));
    }
    let after = read(client, version, ownership, report, commands).await?;
    let (observed, preserved) = owned_pair(&after, ownership)?;
    if !peer_preserved(target, observed) || !peer_preserved(peer, preserved) {
        return Err(failed(path, "read-only monitor changed persisted owned media state"));
    }
    let mut entry = evidence::<DiskTraffic>(path, &raw, CommandExercise::Sampled { rows: raw.len() }, 4);
    entry.verified_arguments.extend(["numbers".into(), "once".into()]);
    commands.push(entry);
    Ok(())
}
