// SPDX-License-Identifier: MIT OR Apache-2.0

//! Discover the owned access concentrator without replacing a successful session check.

use mikrotik_client::Client;
use mikrotik_client::RawCallResult;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::interface::PppoeScanResult;
use mikrotik_types::api::system::Identity;
use mikrotik_types::primitives::MacAddress;
use tokio::time::timeout;

use super::CALL_DEADLINE;
use super::CLIENT;
use super::USER;
use super::call;
use super::controls;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Require the server's live MAC and identity, rather than any incidental discovery row.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let path = "/interface/ethernet/print";
    let raw = call(server, path, &[]).await?;
    let interfaces = record::<EthernetInterface>(report, version, path, &raw)?;
    let mut selected = interfaces
        .iter()
        .filter(|row| row.name.as_ref().is_some_and(|name| name.as_str() == "ether2"));
    let mac = selected.next().and_then(|row| row.mac_address).ok_or_else(mismatch)?;
    if selected.next().is_some() {
        return Err(mismatch());
    }
    let path = "/system/identity/print";
    let raw = call(server, path, &[]).await?;
    let identity = record::<Identity>(report, version, path, &raw)?;
    let name = match identity.as_slice() {
        [row] => row
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or_else(mismatch)?,
        _ => return Err(mismatch()),
    };
    let path = "/interface/pppoe-client/scan";
    let response = disconnected_scan(client, server, version, report).await?;
    let raw = response.rows;
    let discovered = record::<PppoeScanResult>(report, version, path, &raw)?;
    if !find_owned(&discovered, mac, name) {
        return Err(Error::StateMismatch {
            command: path.into(),
            message: format!(
                "owned discovery identities were not matched; {} rows, completion fields {:?}",
                raw.len(),
                response.completion.keys().collect::<Vec<_>>()
            ),
        });
    }
    let mut entry = evidence::<PppoeScanResult>(path, &raw, CommandExercise::Read { rows: raw.len() }, 3);
    // Matching the owned MAC proves interface selection. Timing and rendering flags need separate contracts.
    entry.verified_arguments.insert("interface".into());
    commands.push(entry);
    Ok(())
}

/// Preserve native command context and failure class without crediting an attempted scan.
pub(super) fn retain(
    error: &Error,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) {
    let path = "/interface/pppoe-client/scan";
    let failure = match error {
        Error::Client(native) => failure(native.command().unwrap_or(path), native),
        Error::CommandTimeout { command, .. } => CommandFailure {
            command: command.clone(),
            kind: CommandFailureKind::Timeout,
            message: error.to_string(),
        },
        Error::StateMismatch { command, .. } => CommandFailure {
            command: command.clone(),
            kind: CommandFailureKind::ValueMismatch,
            message: error.to_string(),
        },
        _ => CommandFailure {
            command: path.into(),
            kind: CommandFailureKind::ValueMismatch,
            message: error.to_string(),
        },
    };
    let mut entry = empty_coverage(failure.command.clone(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::Failed(failure);
    commands.push(entry);
    report.target_failures.push(SchemaTargetFailure {
        router_os_version: version.into(),
        router: "peer-client".into(),
        message: error.to_string(),
    });
}

/// Release the owned PPP session before discovery and restore it after every outcome.
async fn disconnected_scan(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
) -> Result<RawCallResult> {
    let result = async {
        call(client, "/interface/pppoe-client/disable", &[("numbers", Some(CLIENT))]).await?;
        controls::disconnected(client, server, version, report).await?;
        let mut response = scan(client, false).await?;
        let as_value = response.rows.is_empty();
        if as_value {
            response = scan(client, true).await?;
        }
        Ok(response)
    }
    .await;
    let restore = call(client, "/interface/pppoe-client/enable", &[("numbers", Some(CLIENT))]).await;
    match (result, restore) {
        (Err(error), Err(cleanup)) => {
            report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.into(),
                router: "peer-client".into(),
                message: cleanup.to_string(),
            });
            Err(error)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(response), Ok(_)) => Ok(response),
    }
}

/// Preserve completion metadata: an empty acknowledgement is not discovery evidence.
async fn scan(client: &Client, as_value: bool) -> Result<RawCallResult> {
    let path = "/interface/pppoe-client/scan";
    let mut attributes = vec![
        ("interface", Some("ether2")),
        ("duration", Some("5s")),
        ("freeze-frame-interval", Some("500ms")),
    ];
    if as_value {
        attributes.push(("as-value", Some("yes")));
    }
    timeout(CALL_DEADLINE, client.call_with_completion(path, &attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: path.into(),
            duration: CALL_DEADLINE,
        })?
        .map_err(Error::Client)
}

/// Every identity component must come from the same native discovery row.
fn find_owned(rows: &[PppoeScanResult], mac: MacAddress, name: &str) -> bool {
    rows.iter().any(|row| {
        row.mac_address == Some(mac) && row.ac_name.as_deref() == Some(name) && row.service.as_deref() == Some(USER)
    })
}

/// Discovery cannot succeed with empty rows, missing fields or an unrelated server.
fn mismatch() -> Error {
    Error::StateMismatch {
        command: "/interface/pppoe-client/scan".into(),
        message: "owned access concentrator MAC, identity and service were not matched".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_requires_all_owned_identity_fields_in_one_row() {
        let mac = "02:00:00:00:00:02".parse().unwrap();
        let owned = PppoeScanResult {
            mac_address: Some(mac),
            ac_name: Some("owned-server".into()),
            service: Some(USER.into()),
            ..PppoeScanResult::default()
        };
        assert!(find_owned(core::slice::from_ref(&owned), mac, "owned-server"));
        assert!(!find_owned(&[], mac, "owned-server"));
        let mut wrong = owned.clone();
        wrong.service = Some("unrelated-service".into());
        assert!(!find_owned(core::slice::from_ref(&wrong), mac, "owned-server"));
        let mut incomplete = owned;
        incomplete.mac_address = None;
        wrong.service = Some(USER.into());
        wrong.ac_name = Some("unrelated-server".into());
        assert!(!find_owned(&[incomplete, wrong], mac, "owned-server"));
    }
}
