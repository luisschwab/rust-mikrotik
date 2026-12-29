// SPDX-License-Identifier: MIT OR Apache-2.0

//! Probe obsolete formatting paths explicitly; exact absence is never inferred from another release.

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::DiskFormatProgress;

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

/// A short filesystem label proves a real transition if a legacy alias remains executable.
const ALIAS_LABEL: &str = "audit-alias";

/// Probe the alternative eject path before the primary contract changes the mounted disk.
pub(super) async fn collect_eject(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let path = if ownership.legacy {
        "/disk/eject"
    } else {
        "/disk/eject-drive"
    };
    let operand = if ownership.legacy { "numbers" } else { "number" };
    let before = read(client, version, ownership, report, commands).await?;
    let (target, _) = owned_pair(&before, ownership)?;
    let expected_fs = if ownership.legacy { "ext3" } else { "ext4" };
    if filesystem(target, ownership) != Some(expected_fs) {
        return Err(failed(path, "eject alias requires the positively formatted owned disk"));
    }
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| failed(path, "owned target has no ID"))?
        .to_string();
    match call(client, path, &[(operand, Some(&id))]).await {
        Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
            let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
            entry.exercise = CommandExercise::Unavailable(failure(path, &error));
            commands.push(entry);
            Ok(())
        }
        Err(error) => Err(error),
        Ok(_) => {
            // Preserve actual persisted-state replies, but an accepted alias needs its own transition proof.
            let after = call(client, "/disk/print", &[]).await?;
            record::<Disk>(report, version, "/disk/print", &after)?;
            Err(failed(
                path,
                "accepted eject alias requires a dedicated state-transition contract",
            ))
        }
    }
}

/// Query the exact alternative formatting path on positively identified disposable media.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let before = read(client, version, ownership, report, commands).await?;
    let (target, peer) = owned_pair(&before, ownership)?;
    let expected_fs = if ownership.legacy { "ext3" } else { "ext4" };
    let path = if ownership.legacy {
        "/disk/format"
    } else {
        "/disk/format-drive"
    };
    if filesystem(target, ownership) != Some(expected_fs)
        || target.fs_label.as_deref().or(target.label.as_deref()) == Some(ALIAS_LABEL)
    {
        return Err(failed(
            path,
            "format alias lacks a distinct owned filesystem-label precondition",
        ));
    }
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| failed(path, "owned target has no row ID"))?
        .to_string();
    let operand = if ownership.legacy { "numbers" } else { "number" };
    let raw = match call(
        client,
        path,
        &[
            (operand, Some(id.as_str())),
            ("file-system", Some(expected_fs)),
            ("label", Some(ALIAS_LABEL)),
        ],
    )
    .await
    {
        Ok(raw) => raw,
        Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
            let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
            entry.exercise = CommandExercise::Unavailable(failure(path, &error));
            commands.push(entry);
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    record::<DiskFormatProgress>(report, version, path, &raw)?;
    let after = read(client, version, ownership, report, commands).await?;
    let (relabeled, preserved) = owned_pair(&after, ownership)?;
    if relabeled.id != target.id
        || filesystem(relabeled, ownership) != Some(expected_fs)
        || relabeled.fs_label.as_deref().or(relabeled.label.as_deref()) != Some(ALIAS_LABEL)
        || !peer_preserved(peer, preserved)
    {
        return Err(failed(
            path,
            "accepted alias did not relabel exactly the selected owned filesystem",
        ));
    }
    let mut entry = evidence::<DiskFormatProgress>(path, &raw, CommandExercise::ProbedMutation { assertions: 4 }, 4);
    entry
        .verified_arguments
        .extend([operand.into(), "file-system".into(), "label".into()]);
    commands.push(entry);
    Ok(())
}
