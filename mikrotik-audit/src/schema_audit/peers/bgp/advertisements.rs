// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dump advertisements from the owned session and verify file creation and cleanup.

use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_client::RawCallResult;
use mikrotik_common::row::Row;
use mikrotik_types::api::routing::BgpAdvertisement;
use mikrotik_types::api::routing::BgpConnection;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::api::service::File;
use mikrotik_types::primitives::BgpOrigin;
use tokio::time::sleep;
use tokio::time::timeout;

use super::INSTANCE;
use super::PEER;
use super::call;
use super::fixtures::ADDRESSES;
use super::fixtures::PREFIXES;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::PropertyProbeFailure;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// A fixed fixture file on a freshly created, isolated guest.
const CAPTURE: &str = "audit-bgp-advertisements.pcap";
/// Capture verification needs metadata; PCAP contents cannot be decoded as wire text.
const FILE_FIELDS: &str = ".id,name,type,size,creation-time,last-modified";
/// Allow asynchronous output to reach the virtual disk.
const DEADLINE: Duration = Duration::from_secs(15);

/// Require the exact owned peer to advertise its local prefix and next hop.
pub(super) async fn rows(
    client: &Client,
    version: &str,
    index: usize,
    report: &mut SchemaAuditReport,
) -> Result<Vec<Row>> {
    let v6 = version.starts_with('6');
    let peer = if v6 {
        PEER.to_owned()
    } else {
        let raw = call(client, "/routing/bgp/session/print", &[]).await?;
        record::<BgpSession>(report, version, "/routing/bgp/session/print", &raw)?
            .into_iter()
            .find(|session| session.instance.as_deref() == Some(INSTANCE) && session.established == Some(true))
            .and_then(|session| session.name)
            .ok_or_else(|| postcondition("/routing/bgp/session/print", "owned active session name is absent"))?
            .to_string()
    };
    let command = "/routing/bgp/advertisements/print";
    let attributes = if v6 {
        vec![("peer", Some(peer.as_str()))]
    } else {
        Vec::new()
    };
    timeout(DEADLINE, async {
        loop {
            let raw = call(client, command, &attributes).await?;
            let advertisements = record::<BgpAdvertisement>(report, version, command, &raw)?;
            if advertisements.iter().any(|row| advertised(row, &peer, index)) {
                break Result::Ok(raw);
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.to_owned(),
        duration: DEADLINE,
    })?
}

/// Compare v6 advertisement getters against the same strictly decoded owned row.
pub(super) async fn getters(client: &Client, raw: &[Row], commands: &mut Vec<CommandCoverage>) -> Result<()> {
    let rows = Client::decode_rows::<BgpAdvertisement>("/routing/bgp/advertisements/print", raw)?;
    let row = rows
        .into_iter()
        .find(|row| row.peer.as_ref().is_some_and(|name| name.as_str() == PEER))
        .ok_or_else(|| postcondition("/routing/bgp/advertisements/print", "owned advertisement is absent"))?;
    let number = row
        .id
        .ok_or_else(|| postcondition("/routing/bgp/advertisements/print", "owned advertisement ID is absent"))?
        .to_string();
    let command = "/routing/bgp/advertisements/get";
    let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Fixture);
    for property in ["prefix", "nexthop", "origin", "peer"] {
        let expected = raw
            .iter()
            .find(|raw| raw.get(".id").is_some_and(|id| id == &number))
            .and_then(|raw| raw.get(property))
            .ok_or_else(|| postcondition(command, "printed property is absent"))?;
        let result = timeout(
            DEADLINE,
            client.call_with_completion(command, &[("number", Some(&number)), ("value-name", Some(property))]),
        )
        .await;
        let failed = match result {
            Err(_) => Some(CommandFailure {
                command: command.to_owned(),
                kind: CommandFailureKind::Timeout,
                message: "owned advertisement getter timed out".to_owned(),
            }),
            Ok(Err(error)) => Some(failure(command, &error)),
            Ok(Ok(result)) => record_scalar(&mut entry, property, expected, &result),
        };
        if let Some(failed) = failed {
            entry.property_failures.push(PropertyProbeFailure {
                property: property.to_owned(),
                kind: failed.kind,
            });
            entry.exercise = CommandExercise::Failed(failed);
        }
    }
    entry.assertions = entry.verified_properties.len();
    if entry.property_failures.is_empty() {
        entry.exercise = CommandExercise::Read { rows: entry.assertions };
    }
    commands.push(entry);
    Ok(())
}

/// An accepted getter without `ret` provides no property or command evidence.
fn record_scalar(
    entry: &mut CommandCoverage,
    property: &str,
    expected: &str,
    result: &RawCallResult,
) -> Option<CommandFailure> {
    let (kind, message) = match result.completion.get("ret") {
        None => (
            CommandFailureKind::MissingScalar,
            "owned advertisement getter returned no scalar",
        ),
        Some(value) => {
            entry.returned_properties.insert(property.to_owned());
            if value == expected {
                entry.verified_properties.insert(property.to_owned());
                return None;
            }
            (
                CommandFailureKind::ValueMismatch,
                "owned advertisement getter differs from print",
            )
        }
    };
    Some(CommandFailure {
        command: entry.command.clone(),
        kind,
        message: message.to_owned(),
    })
}

/// Sparse rows, another peer, or another destination cannot satisfy the fixture.
fn advertised(row: &BgpAdvertisement, peer: &str, index: usize) -> bool {
    row.peer.as_ref().is_some_and(|name| name.as_str() == peer)
        && row
            .prefix
            .as_ref()
            .is_some_and(|prefix| prefix.to_string() == PREFIXES[index])
        && row
            .next_hop
            .is_some_and(|address| address.to_string() == ADDRESSES[index])
        && row.origin == Some(BgpOrigin::Igp)
}

/// Require a newly created capture larger than a header, then remove its exact ID.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let raw = call(client, "/routing/bgp/connection/print", &[]).await?;
    let connections = record::<BgpConnection>(report, version, "/routing/bgp/connection/print", &raw)?;
    if !connections.iter().any(|connection| {
        connection.name.as_deref() == Some(PEER)
            && connection.instance.as_deref() == Some(INSTANCE)
            && connection.output_keep_sent_attributes == Some(true)
    }) {
        return Err(postcondition(
            "/routing/bgp/connection/print",
            "owned connection does not retain advertisements",
        ));
    }
    commands.push(evidence::<BgpConnection>(
        "/routing/bgp/connection/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        1,
    ));
    let raw = call(client, "/file/print", &[(".proplist", Some(FILE_FIELDS))]).await?;
    let files = record::<File>(report, version, "/file/print", &raw)?;
    if files.iter().any(|file| file.name.as_deref() == Some(CAPTURE)) {
        return Err(postcondition("/file/print", "owned capture already exists"));
    }
    let raw = call(client, "/routing/bgp/session/print", &[]).await?;
    let sessions = record::<BgpSession>(report, version, "/routing/bgp/session/print", &raw)?;
    let session = sessions
        .into_iter()
        .find(|session| {
            session.instance.as_deref() == Some(INSTANCE)
                && session.established == Some(true)
                && session.output_keep_sent_attributes == Some(true)
        })
        .ok_or_else(|| postcondition("/routing/bgp/session/print", "owned established session is absent"))?;
    let number = session
        .id
        .ok_or_else(|| postcondition("/routing/bgp/session/print", "owned session ID is absent"))?
        .to_string();
    let command = "/routing/bgp/session/dump-saved-advertisements";
    call(
        client,
        command,
        &[("numbers", Some(&number)), ("save-to", Some(CAPTURE))],
    )
    .await?;
    let (raw, file) = timeout(DEADLINE, async {
        loop {
            let raw = call(client, "/file/print", &[(".proplist", Some(FILE_FIELDS))]).await?;
            let files = record::<File>(report, version, "/file/print", &raw)?;
            if let Some(file) = files
                .into_iter()
                .find(|file| file.name.as_deref() == Some(CAPTURE) && file.size.is_some_and(|size| size.bytes() > 24))
            {
                break Result::Ok((raw, file));
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.to_owned(),
        duration: DEADLINE,
    })??;
    let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Fixture);
    entry.assertions = 2;
    entry.exercise = CommandExercise::ProbedMutation { assertions: 2 };
    entry
        .verified_arguments
        .extend(["numbers".to_owned(), "save-to".to_owned()]);
    commands.push(entry);
    commands.push(evidence::<File>(
        "/file/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        2,
    ));
    let number = file
        .id
        .ok_or_else(|| postcondition("/file/print", "owned capture ID is absent"))?
        .to_string();
    call(client, "/file/remove", &[("numbers", Some(&number))]).await?;
    let raw = call(client, "/file/print", &[(".proplist", Some(FILE_FIELDS))]).await?;
    let files = record::<File>(report, version, "/file/print", &raw)?;
    if files.iter().any(|file| file.name.as_deref() == Some(CAPTURE)) {
        return Err(postcondition("/file/remove", "owned capture remains after removal"));
    }
    let mut entry = empty_coverage("/file/remove".to_owned(), CommandOrigin::Fixture);
    entry.assertions = 1;
    entry.exercise = CommandExercise::ProbedMutation { assertions: 1 };
    commands.push(entry);
    Ok(())
}

/// Report command-local state failures without file contents or response values.
fn postcondition(command: &str, message: &str) -> Error {
    Error::Io(io::Error::other(format!("{command}: {message}")))
}

#[cfg(test)]
mod tests {
    use mikrotik_client::RawCallResult;
    use mikrotik_common::row::Row;
    use mikrotik_types::api::routing::BgpAdvertisement;
    use serde::Deserialize;

    use super::advertised;
    use super::record_scalar;
    use crate::schema_audit::inventory::CommandFailureKind;
    use crate::schema_audit::inventory::CommandOrigin;
    use crate::schema_audit::inventory::empty_coverage;

    #[test]
    fn unrelated_peers_prefixes_and_sparse_replies_cannot_satisfy_advertisement_checks() {
        let raw = Row::from([
            ("peer".to_owned(), "audit-live-peer-1".to_owned()),
            ("dst".to_owned(), "198.51.100.0/24".to_owned()),
            ("nexthop".to_owned(), "192.0.2.1".to_owned()),
            ("origin".to_owned(), "0".to_owned()),
        ]);
        let row: BgpAdvertisement = mikrotik_types::deserialize(&raw).unwrap();
        assert!(advertised(&row, "audit-live-peer-1", 0));
        assert!(!advertised(&row, "another-peer", 0));
        assert!(!advertised(&row, "audit-live-peer-1", 1));
        for field in ["peer", "dst", "nexthop", "origin"] {
            let mut sparse = raw.clone();
            sparse.remove(field);
            let row = mikrotik_types::deserialize(&sparse).unwrap();
            assert!(!advertised(&row, "audit-live-peer-1", 0));
        }
    }
    #[test]
    fn captured_empty_getter_completions_supply_no_verified_property_evidence() {
        #[derive(Deserialize)]
        struct Capture {
            selector: String,
            property: String,
            rows: Option<Vec<Row>>,
            completion: Option<Row>,
        }
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-bgp-getters.json"
        ))
        .unwrap();
        let mut checked = 0;
        for capture in captures.into_iter().filter(|capture| capture.selector == "number") {
            let mut entry = empty_coverage("/routing/bgp/advertisements/get".to_owned(), CommandOrigin::Fixture);
            let result = RawCallResult {
                rows: capture.rows.unwrap(),
                completion: capture.completion.unwrap(),
            };
            let failed = record_scalar(&mut entry, &capture.property, "owned-value", &result).unwrap();
            assert_eq!(failed.kind, CommandFailureKind::MissingScalar);
            assert_eq!(failed.command, "/routing/bgp/advertisements/get");
            assert!(entry.returned_properties.is_empty());
            assert!(entry.verified_properties.is_empty());
            checked += 1;
        }
        assert_eq!(checked, 4);
        let mut entry = empty_coverage("/routing/bgp/advertisements/get".to_owned(), CommandOrigin::Fixture);
        let mut result = RawCallResult {
            rows: Vec::new(),
            completion: Row::from([("ret".to_owned(), "wrong-prefix".to_owned())]),
        };
        assert_eq!(
            record_scalar(&mut entry, "prefix", "198.51.100.0/24", &result)
                .unwrap()
                .kind,
            CommandFailureKind::ValueMismatch
        );
        assert!(entry.returned_properties.contains("prefix"));
        assert!(entry.verified_properties.is_empty());
        result.completion.insert("ret".to_owned(), "198.51.100.0/24".to_owned());
        assert!(record_scalar(&mut entry, "prefix", "198.51.100.0/24", &result).is_none());
        assert!(entry.verified_properties.contains("prefix"));
    }
}
