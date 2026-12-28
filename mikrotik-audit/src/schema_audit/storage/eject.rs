// SPDX-License-Identifier: MIT OR Apache-2.0

//! Eject only the formatted owned disk, then require a real rescan transition.

use core::time::Duration;

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::DiskScanResponse;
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
use super::record;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;

/// Credit native ejection state with an intact peer; rescan must restore the owned filesystem.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let path = if ownership.legacy {
        "/disk/eject-drive"
    } else {
        "/disk/eject"
    };
    let operand = if ownership.legacy { "number" } else { "numbers" };
    let before = read(client, version, ownership, report, commands).await?;
    let (target, peer) = owned_pair(&before, ownership)?;
    let expected_fs = if ownership.legacy { "ext3" } else { "ext4" };
    if filesystem(target, ownership) != Some(expected_fs) {
        return Err(failed(path, "ejection requires the selected owned filesystem"));
    }
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| failed(path, "owned target has no ID"))?
        .to_string();
    let raw = match call(client, path, &[(operand, Some(&id))]).await {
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
        return Err(failed(path, "ejection returned unexpected data rows"));
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let raw_after = call(client, "/disk/print", &[]).await?;
        let after = record::<Disk>(report, version, "/disk/print", &raw_after)?;
        if ejected(&after, target, peer, ownership) {
            let mut entry = evidence::<Disk>(path, &raw, CommandExercise::ProbedMutation { assertions: 4 }, 4);
            entry.verified_arguments.insert(operand.into());
            commands.push(entry);
            return scan(client, version, ownership, report, commands, target, peer).await;
        }
        // While the asynchronous operation finishes, both original rows must remain identifiable.
        let (remaining, preserved) = owned_pair(&after, ownership)?;
        if !peer_preserved(target, remaining) || !peer_preserved(peer, preserved) {
            return Err(failed(path, "ejection changed unrelated persisted disk state"));
        }
        if Instant::now() >= deadline {
            return Err(failed(path, "selected owned disk remained present after ejection"));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// A missing disk or inactive slot must identify the selected media and preserve the complete peer.
fn ejected(after: &[Disk], target: &Disk, peer: &Disk, ownership: &Ownership) -> bool {
    if after.len() == 1 {
        return peer_preserved(peer, &after[0]);
    }
    if after.len() != 2 {
        return false;
    }
    let Some(preserved) = after.iter().find(|row| row.id == peer.id) else {
        return false;
    };
    let Some(ejected) = after.iter().find(|row| row.id == target.id) else {
        return false;
    };
    if !peer_preserved(peer, preserved) {
        return false;
    }
    if ownership.legacy {
        // v6 keeps the physical media row, replacing its mounted partition with raw capacity.
        ejected.disk == target.disk
            && ejected.size.is_some_and(|size| size.bytes() == ownership.sizes[0])
            && ejected.disk_type.as_deref() == Some("unknown")
            && ejected.name.as_deref() == Some("")
            && ejected.label.as_deref() == Some("")
    } else {
        // v7 may retain an empty slot placeholder after the physical media disappears.
        let (Some(model), Some(serial)) = (target.model.as_deref(), target.serial.as_deref()) else {
            return false;
        };
        ejected.slot == target.slot
            && ejected.empty == Some(true)
            && ejected.block_device == Some(false)
            && ejected.mounted == Some(false)
            && ejected.fs.as_deref() == Some("-")
            && ejected.serial.is_none()
            && ejected.size.is_none()
            // Older v7 releases omit last-seen; when supplied, it must identify this exact disk.
            && ejected
                .last_seen
                .as_deref()
                .is_none_or(|last_seen| last_seen == format!("{model} {serial}"))
    }
}

/// Probe scan only with a positively missing disk that the runner still supplies to the guest.
async fn scan(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
    target: &Disk,
    peer: &Disk,
) -> Result<()> {
    let path = "/disk/scan";
    let raw = match call(client, path, &[]).await {
        Ok(raw) => raw,
        Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
            let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
            entry.exercise = CommandExercise::Unavailable(failure(path, &error));
            commands.push(entry);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    record::<DiskScanResponse>(report, version, path, &raw)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let raw_after = call(client, "/disk/print", &[]).await?;
        let after = record::<Disk>(report, version, "/disk/print", &raw_after)?;
        if scan_restored(&after, target, peer, ownership)? {
            commands.push(evidence::<DiskScanResponse>(
                path,
                &raw,
                CommandExercise::ProbedMutation { assertions: 4 },
                4,
            ));
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(failed(path, "scan did not restore the positively ejected disk"));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// An inactive slot is pending discovery, not an ownership error. Validate the peer on every poll.
fn scan_restored(after: &[Disk], target: &Disk, peer: &Disk, ownership: &Ownership) -> Result<bool> {
    if ejected(after, target, peer, ownership) {
        return Ok(false);
    }
    let (restored, preserved) = owned_pair(after, ownership)
        .map_err(|_| failed("/disk/scan", "scan changed unrelated owned-media inventory"))?;
    if !peer_preserved(peer, preserved) {
        return Err(failed("/disk/scan", "scan changed the independent peer"));
    }
    // Re-enumeration can assign a new API ID; every persisted filesystem property must still match.
    let mut expected = target.clone();
    expected.id.clone_from(&restored.id);
    Ok(peer_preserved(&expected, restored))
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct EjectionCapture {
        before: Vec<Row>,
        after: Vec<Row>,
    }

    #[test]
    fn ejection_requires_the_complete_unchanged_peer_and_absent_target() {
        let rows = super::super::tests::native_rows();
        let ownership = Ownership {
            legacy: false,
            sizes: [67_108_864, 100_663_296],
        };
        let target = &rows[0];
        let peer = &rows[1];
        assert!(ejected(core::slice::from_ref(peer), target, peer, &ownership));
        assert!(!ejected(&rows, target, peer, &ownership));
        assert!(!ejected(&[], target, peer, &ownership));
        assert!(!ejected(core::slice::from_ref(target), target, peer, &ownership));
        let mut changed = peer.clone();
        changed.fs = Some("ext4".into());
        assert!(!ejected(&[changed], target, peer, &ownership));
    }

    #[test]
    fn native_legacy_raw_media_and_v7_empty_slots_prove_selected_ejection() {
        for (legacy, input) in [
            (
                true,
                include_str!("../../../tests/fixtures/chr-owned-storage-ejection-6.json"),
            ),
            (
                false,
                include_str!("../../../tests/fixtures/chr-owned-storage-ejection-7.json"),
            ),
            (
                false,
                include_str!("../../../tests/fixtures/chr-owned-storage-ejection-7-legacy.json"),
            ),
        ] {
            let capture: EjectionCapture = serde_json::from_str(input).unwrap();
            let before = Client::decode_rows::<Disk>("/disk/print", &capture.before).unwrap();
            let mut after = Client::decode_rows::<Disk>("/disk/print", &capture.after).unwrap();
            let ownership = Ownership {
                legacy,
                sizes: [67_108_864, 100_663_296],
            };
            assert!(ejected(&after, &before[0], &before[1], &ownership));
            assert!(!scan_restored(&after, &before[0], &before[1], &ownership).unwrap());
            assert!(scan_restored(&before, &before[0], &before[1], &ownership).unwrap());
            assert!(!ejected(&before, &before[0], &before[1], &ownership));
            if !legacy {
                let last_seen = after[0].last_seen.clone();
                after[0].last_seen = Some("different owned disk".into());
                assert!(!ejected(&after, &before[0], &before[1], &ownership));
                after[0].last_seen = last_seen;
            }
            after[1].disk_type = Some("changed".into());
            assert!(!ejected(&after, &before[0], &before[1], &ownership));
            assert!(scan_restored(&after, &before[0], &before[1], &ownership).is_err());
        }
    }
}
