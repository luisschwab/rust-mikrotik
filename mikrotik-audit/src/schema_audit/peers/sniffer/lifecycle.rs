// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify owned capture file creation, cleanup, and release-specific reset behavior.

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_common::row::Row;
use mikrotik_types::api::service::File;
use mikrotik_types::api::tool::Sniffer;

use super::call;
use super::missing;
use super::mutation;
use super::settings;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Created only on these disposable guests and removed before the audit ends.
const CAPTURE_FILE: &str = "audit-owned-sniffer.pcap";

/// Require a nonempty capture file and its subsequent removal before reset.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let (_, before) = files(client, version, report).await?;
    if before.iter().any(|row| row.name.as_deref() == Some(CAPTURE_FILE)) {
        return Err(missing("/tool/sniffer/save"));
    }
    call(client, "/tool/sniffer/save", &[("file-name", Some(CAPTURE_FILE))]).await?;
    let (raw, after) = files(client, version, report).await?;
    let capture = after
        .iter()
        .find(|row| row.name.as_deref() == Some(CAPTURE_FILE))
        .ok_or_else(|| missing("/tool/sniffer/save"))?;
    if capture.file_type.as_deref() != Some(".pcap file") || !capture.size.is_some_and(|size| size.bytes() > 24) {
        return Err(missing("/tool/sniffer/save"));
    }
    let id = capture.id.as_ref().ok_or_else(|| missing("/file/print"))?.to_string();
    let mut saved = mutation("/tool/sniffer/save", 2);
    saved.verified_arguments.insert("file-name".to_owned());
    commands.push(saved);
    commands.push(evidence::<File>(
        "/file/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        2,
    ));
    call(client, "/file/remove", &[("numbers", Some(&id))]).await?;
    let (raw, after) = files(client, version, report).await?;
    if after.iter().any(|row| {
        row.name.as_deref() == Some(CAPTURE_FILE) || row.id.as_ref().is_some_and(|row_id| row_id.to_string() == id)
    }) {
        return Err(missing("/file/remove"));
    }
    let mut removed = mutation("/file/remove", 1);
    removed.verified_arguments.insert("numbers".to_owned());
    commands.push(removed);
    commands.push(evidence::<File>(
        "/file/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        1,
    ));
    reset(client, version, report, commands).await
}

/// An unsupported reset remains explicit evidence; an accepted reset must restore settings.
async fn reset(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    match call(client, "/tool/sniffer/reset", &[]).await {
        Err(Error::Client(ClientError::UnsupportedCommand { message, .. })) => {
            let mut entry = empty_coverage("/tool/sniffer/reset".to_owned(), CommandOrigin::Fixture);
            entry.exercise = CommandExercise::Unavailable(CommandFailure {
                command: entry.command.clone(),
                kind: CommandFailureKind::Unsupported,
                message,
            });
            commands.push(entry);
        }
        Err(error) => return Err(error),
        Ok(_) => {
            let settings = settings(client, version, report, commands).await?;
            if !reset_settings(&settings) {
                return Err(missing("/tool/sniffer/reset"));
            }
            commands.push(mutation("/tool/sniffer/reset", 4));
        }
    }
    Ok(())
}

/// Reset clears filters and restores buffer/header settings without claiming it deletes packets.
fn reset_settings(settings: &Sniffer) -> bool {
    // Some releases return explicit empty strings for cleared filters.
    settings.filter_interface.as_deref().is_none_or(str::is_empty)
        && settings.filter_ip_protocol.as_deref().is_none_or(str::is_empty)
        && settings.filter_port.is_empty()
        && settings.only_headers == Some(false)
        && settings.memory_limit.is_some_and(|size| size.kibibytes() == 100)
        && settings.running == Some(false)
}

/// Strict file metadata reads never retain file contents in audit reports.
async fn files(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<(Vec<Row>, Vec<File>)> {
    let raw = call(client, "/file/print", &[]).await?;
    let rows = record::<File>(report, version, "/file/print", &raw)?;
    Ok((raw, rows))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        command: String,
        rows: Option<Vec<Row>>,
        error: Option<String>,
    }

    #[test]
    fn captured_reset_changes_settings_on_v7_and_is_explicitly_rejected_on_v6() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-sniffer-lifecycle.json"
        ))
        .unwrap();
        for capture in captures {
            let v7 = capture.router_os_version.starts_with('7');
            match capture.command.as_str() {
                "/tool/sniffer/reset" => assert_eq!(capture.error.is_none(), v7),
                "/tool/sniffer/print" => {
                    let row = Client::decode_rows::<Sniffer>(&capture.command, &capture.rows.unwrap())
                        .unwrap()
                        .remove(0);
                    assert_eq!(reset_settings(&row), v7);
                    if v7 {
                        let mut retained_filter = row;
                        retained_filter.filter_interface = Some(String::new());
                        retained_filter.filter_ip_protocol = Some(String::new());
                        assert!(reset_settings(&retained_filter));
                        retained_filter.filter_interface = Some("ether2".to_owned());
                        assert!(!reset_settings(&retained_filter));
                        retained_filter.filter_interface = None;
                        retained_filter.filter_ip_protocol = Some("tcp".to_owned());
                        assert!(!reset_settings(&retained_filter));
                        retained_filter.filter_ip_protocol = None;
                        retained_filter.filter_port.push("btserv".to_owned());
                        assert!(!reset_settings(&retained_filter));
                    }
                }
                "/file/print" => {
                    let row = Client::decode_rows::<File>(&capture.command, &capture.rows.unwrap())
                        .unwrap()
                        .remove(0);
                    assert_eq!(row.name.as_deref(), Some(CAPTURE_FILE));
                    assert!(row.size.unwrap().bytes() > 24);
                }
                other => panic!("unexpected lifecycle capture {other}"),
            }
        }
    }
}
