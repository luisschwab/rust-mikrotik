// SPDX-License-Identifier: MIT OR Apache-2.0

//! Positive bounded read benchmarks on the blank peer, with tag cancellation and state readback.

use core::num::NonZeroUsize;
use core::time::Duration;

use mikrotik_client::Error as ClientError;
use mikrotik_client::StreamTermination;
use mikrotik_types::api::service::DiskTestDirection;
use mikrotik_types::api::service::DiskTestKind;
use mikrotik_types::api::service::DiskTestPattern;
use mikrotik_types::api::service::DiskTestProgress;

use super::Client;
use super::CommandCoverage;
use super::CommandExercise;
use super::Error;
use super::Ownership;
use super::Result;
use super::SchemaAuditReport;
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

/// Verify actual read I/O instead of crediting an initial zero-statistics progress row.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    pattern: DiskTestPattern,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let before = read(client, version, ownership, report, commands).await?;
    let (formatted, blank) = owned_pair(&before, ownership)?;
    let path = "/disk/test";
    if blank.mounted == Some(true) || filesystem(blank, ownership).is_some_and(|fs| !matches!(fs, "" | "-" | "unknown"))
    {
        return Err(failed(path, "read test requires the positively blank owned peer"));
    }
    let id = blank
        .id
        .as_ref()
        .ok_or_else(|| failed(path, "owned blank peer has no ID"))?
        .to_string();
    let attributes = [
        ("disk", Some(id.as_str())),
        ("direction", Some("read")),
        ("thread-count", Some("1")),
        ("freeze-frame-interval", Some("200ms")),
        ("pattern", Some(pattern.as_str())),
        ("type", Some("device")),
        ("block-size", Some("65536")),
    ];
    let limit = NonZeroUsize::new(8).ok_or_else(|| failed(path, "sample row limit must be positive"))?;
    let sample = client
        .sample_stream_with_outcome(path, &attributes, Duration::from_secs(20), limit)
        .await?;
    let (raw, termination) = sample.into_parts();
    if let StreamTermination::Trap(error) = termination {
        // Strictly decode and capture actual partial progress while preserving the failure outcome.
        if !raw.is_empty() {
            record::<DiskTestProgress>(report, version, path, &raw)?;
        }
        if matches!(error, ClientError::UnsupportedCommand { .. }) {
            let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
            entry.exercise = CommandExercise::Unavailable(failure(path, &error));
            commands.push(entry);
            return Ok(());
        }
        return Err(Error::Client(error));
    }
    let progress = record::<DiskTestProgress>(report, version, path, &raw)?;
    check_progress(&progress, blank.slot.as_deref(), pattern)?;
    let after = read(client, version, ownership, report, commands).await?;
    let (preserved, tested) = owned_pair(&after, ownership)?;
    if !peer_preserved(formatted, preserved) || !peer_preserved(blank, tested) {
        return Err(failed(path, "read test changed persisted media state"));
    }
    let mut entry = evidence::<DiskTestProgress>(path, &raw, CommandExercise::Sampled { rows: raw.len() }, 5);
    entry
        .verified_arguments
        .extend(attributes.iter().map(|(key, _)| (*key).to_owned()));
    commands.push(entry);
    Ok(())
}

/// Every sample must identify the requested read test, and at least one must prove real I/O.
fn check_progress(progress: &[DiskTestProgress], slot: Option<&str>, pattern: DiskTestPattern) -> Result<()> {
    if slot.is_none()
        || progress.is_empty()
        || progress.iter().any(|row| {
            row.disk.as_deref() != slot
                || row.dir != Some(DiskTestDirection::Read)
                || row.pattern != Some(pattern)
                || row.kind != Some(DiskTestKind::Device)
                || !row.bsize.is_some_and(|size| size.bytes() == 65_536)
        })
        || !progress.iter().any(|row| {
            row.bytes.is_some_and(|bytes| bytes.bytes() > 0)
                && row.iops.is_some_and(|count| count > 0)
                && row.rate.is_some_and(|rate| rate > 0)
        })
    {
        return Err(failed(
            "/disk/test",
            "bounded progress lacks selected-disk positive read I/O",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;

    use super::*;

    #[test]
    fn native_read_contract_rejects_zero_statistics_wrong_slot_and_write_direction() {
        let raw: Vec<Row> = serde_json::from_str(include_str!(
            "../../../../mikrotik-types/tests/fixtures/chr-disk-test-progress.json"
        ))
        .unwrap();
        let progress = Client::decode_rows::<DiskTestProgress>("/disk/test", &raw).unwrap();
        assert!(check_progress(&progress, Some("sata2"), DiskTestPattern::Sequential).is_ok());
        assert!(check_progress(&progress, Some("sata1"), DiskTestPattern::Sequential).is_err());
        assert!(check_progress(&progress, None, DiskTestPattern::Sequential).is_err());
        assert!(check_progress(&progress[..1], Some("sata2"), DiskTestPattern::Sequential).is_err());
        let mut write = progress;
        write[0].dir = Some(DiskTestDirection::Write);
        assert!(check_progress(&write, Some("sata2"), DiskTestPattern::Sequential).is_err());
    }
}
