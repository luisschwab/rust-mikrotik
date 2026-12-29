// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reset actual virtual Ethernet driver counters after owned-link packet traffic.
mod software;
use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::interface::EthernetCounters;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::tool::PingResult;
use tokio::time::sleep;
use tokio::time::timeout;

use super::evidence;
use super::record;
use super::record_projected;
use super::topology;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::DiscoveryStatus;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;

/// Generate packets over the owned ether2 link, reset its counters and require fresh accumulation.
///
/// No management-interface reset is permitted. Its driver counters and every
/// Ethernet row's configuration must survive the selected reset.
///
/// # Errors
/// Returns topology, startup or connection errors. Native and postcondition
/// failures remain in the report with their exact endpoint.
pub async fn audit_ethernet_counter_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    let version = topology::version(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let client = scenario
        .device("peer-client")
        .ok_or_else(|| mismatch("/interface/ethernet", "owned client missing"))?
        .client()
        .await?;
    let mut report = SchemaAuditReport::default();
    let mut commands = Vec::new();
    if let Err(error) = collect(&client, version, &mut report, &mut commands).await {
        let detail = match &error {
            Error::Client(error) => failure(error.command().unwrap_or("/interface/ethernet/reset-counters"), error),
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
                command: "/interface/ethernet/reset-counters".into(),
                kind: CommandFailureKind::Transport,
                message: error.to_string(),
            },
        };
        let mut entry = empty_coverage(detail.command.clone(), CommandOrigin::Fixture);
        entry.exercise = if matches!(error, Error::Client(ClientError::UnsupportedCommand { .. })) {
            CommandExercise::Unavailable(detail)
        } else {
            CommandExercise::Failed(detail)
        };
        commands.push(entry);
        report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.into(),
            router: "peer-client".into(),
            message: error.to_string(),
        });
    }
    report.inventories.push(CommandInventory {
        router: "peer-client".into(),
        router_os_version: version.into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands,
    });
    Ok(report)
}

/// A reset must affect the selected positively populated counter set and no independent interface.
async fn collect(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    warm_link(client, version, report).await?;
    traffic(client, version, report).await?;
    let before = stats(client, version, report).await?;
    let selected = interface(&before, "ether2")?;
    let peer = interface(&before, "ether1")?;
    if !populated(&selected.counters) {
        return software::exercise(client, version, report, commands, selected).await;
    }
    let id = selected
        .id
        .as_ref()
        .ok_or_else(|| mismatch("/interface/ethernet/reset-counters", "owned interface has no ID"))?
        .as_str();
    let command = "/interface/ethernet/reset-counters";
    let raw = call(client, command, &[("numbers", Some(id))]).await?;
    if !raw.is_empty() {
        return Err(mismatch(command, "counter reset returned unexpected data rows"));
    }
    let after = stats(client, version, report).await?;
    let reset = interface(&after, "ether2")?;
    if !reset_effect(&selected.counters, &reset.counters)
        || !monotonic(&peer.counters, &interface(&after, "ether1")?.counters)
        || !same_configuration(&before, &after)
    {
        return Err(mismatch(
            command,
            "selected counters did not reset or independent state changed",
        ));
    }
    traffic(client, version, report).await?;
    let recovered = stats(client, version, report).await?;
    if !populated(&interface(&recovered, "ether2")?.counters) || !same_configuration(&before, &recovered) {
        return Err(mismatch(
            command,
            "selected interface did not accumulate fresh traffic after reset",
        ));
    }
    let mut entry = evidence::<EthernetInterface>(command, &raw, CommandExercise::ProbedMutation { assertions: 8 }, 8);
    entry.verified_arguments.insert("numbers".into());
    commands.push(entry);
    Ok(())
}

/// Require a unique native interface rather than assuming row order or numeric IDs.
fn interface<'a>(rows: &'a [EthernetInterface], name: &str) -> Result<&'a EthernetInterface> {
    let mut matched = rows
        .iter()
        .filter(|row| row.name.as_ref().is_some_and(|actual| actual.as_str() == name));
    let row = matched
        .next()
        .ok_or_else(|| mismatch("/interface/ethernet/print", "owned interface missing"))?;
    if matched.next().is_some() {
        return Err(mismatch("/interface/ethernet/print", "owned interface ambiguous"));
    }
    Ok(row)
}

/// Read every advertised driver-stat row without hiding unknown fields through projections.
async fn stats(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<Vec<EthernetInterface>> {
    let command = "/interface/ethernet/print";
    let mut baseline = Vec::new();
    for attributes in [
        vec![("stats", Some(""))],
        vec![("stats", None)],
        vec![("detail", Some(""))],
        vec![("detail", None)],
    ] {
        let raw = call(client, command, &attributes).await?;
        let rows = record::<EthernetInterface>(report, version, command, &raw)?;
        if rows.iter().any(|row| !row.counters.driver_rx_byte.is_empty()) {
            return Ok(rows);
        }
        baseline = rows;
    }
    // An unsupported field can truncate a v6 property list. Keep known identity
    // anchors first and request each driver counter independently.
    for field in [
        "driver-rx-byte",
        "driver-tx-byte",
        "driver-rx-packet",
        "driver-tx-packet",
    ] {
        let properties = format!(".id,name,{field}");
        let projection = BTreeSet::from([".id".into(), "name".into(), field.into()]);
        let raw = call(client, command, &[(".proplist", Some(&properties))]).await?;
        let rows = record_projected::<EthernetInterface>(report, version, command, &raw, Some(&projection))?;
        for row in rows {
            let target = baseline
                .iter_mut()
                .find(|target| target.id.is_some() && target.id == row.id && target.name == row.name)
                .ok_or_else(|| mismatch(command, "projected counter changed interface ownership"))?;
            match field {
                "driver-rx-byte" => target.counters.driver_rx_byte = row.counters.driver_rx_byte,
                "driver-tx-byte" => target.counters.driver_tx_byte = row.counters.driver_tx_byte,
                "driver-rx-packet" => target.counters.driver_rx_packet = row.counters.driver_rx_packet,
                "driver-tx-packet" => target.counters.driver_tx_packet = row.counters.driver_tx_packet,
                _ => unreachable!("the driver field list is fixed"),
            }
        }
    }
    Ok(baseline)
}

/// Separate native link/ARP convergence from the measured packet cohort.
async fn warm_link(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<()> {
    let duration = Duration::from_secs(15);
    timeout(duration, async {
        loop {
            let raw = call(
                client,
                "/ping",
                &[
                    ("address", Some("192.0.2.2")),
                    ("count", Some("3")),
                    ("interval", Some("100ms")),
                ],
            )
            .await?;
            let rows = record::<PingResult>(report, version, "/ping", &raw)?;
            if rows.len() == 3 && rows.iter().all(|row| row.time.is_some() && row.size.is_some()) {
                break Ok::<_, Error>(());
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| mismatch("/ping", "owned link did not become ready"))?
}

/// Seed 100 real request/reply packets; timeout samples do not count as traffic.
async fn traffic(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<()> {
    let command = "/ping";
    let raw = call(
        client,
        command,
        &[
            ("address", Some("192.0.2.2")),
            ("count", Some("100")),
            ("interval", Some("20ms")),
            ("size", Some("1400")),
        ],
    )
    .await?;
    let rows = record::<PingResult>(report, version, command, &raw)?;
    if rows
        .iter()
        .filter(|row| row.time.is_some() && row.size.is_some_and(|size| size >= 1400))
        .count()
        < 90
    {
        return Err(mismatch(
            command,
            "owned link did not complete sufficient request/reply traffic",
        ));
    }
    Ok(())
}

/// Require substantial received and transmitted bytes before attempting reset.
fn populated(counters: &EthernetCounters) -> bool {
    counters.driver_rx_byte.iter().copied().map(u128::from).sum::<u128>() >= 100_000
        && counters.driver_tx_byte.iter().copied().map(u128::from).sum::<u128>() >= 100_000
}

/// Background link discovery may emit packets; all selected driver byte counts must still fall sharply.
fn reset_effect(before: &EthernetCounters, after: &EthernetCounters) -> bool {
    populated(before)
        && !after.driver_rx_byte.is_empty()
        && !after.driver_tx_byte.is_empty()
        && after.driver_rx_byte.iter().copied().map(u128::from).sum::<u128>() < 10_000
        && after.driver_tx_byte.iter().copied().map(u128::from).sum::<u128>() < 10_000
}

/// The independent management driver must retain each native counter, including multi-slot drivers.
fn monotonic(before: &EthernetCounters, after: &EthernetCounters) -> bool {
    if before.driver_rx_byte.is_empty() || before.driver_tx_byte.is_empty() {
        return false;
    }
    [
        &before.driver_rx_byte,
        &before.driver_tx_byte,
        &before.driver_rx_packet,
        &before.driver_tx_packet,
    ]
    .into_iter()
    .zip([
        &after.driver_rx_byte,
        &after.driver_tx_byte,
        &after.driver_rx_packet,
        &after.driver_tx_packet,
    ])
    .all(|(old, new)| old.len() == new.len() && old.iter().zip(new).all(|(old, new)| new >= old))
}

/// Driver counters vary; every row ID and noncounter property must remain unchanged.
fn same_configuration(before: &[EthernetInterface], after: &[EthernetInterface]) -> bool {
    before.len() == after.len()
        && before.iter().all(|old| {
            old.id.is_some()
                && after.iter().find(|new| old.id == new.id).is_some_and(|new| {
                    let mut old = old.clone();
                    let mut new = new.clone();
                    old.counters = EthernetCounters::default();
                    new.counters = EthernetCounters::default();
                    old == new
                })
        })
}

/// Keep finite packet and counter operations bounded independently of guest boot.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    let duration = Duration::from_secs(15);
    timeout(duration, client.call(command, attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.into(),
            duration,
        })?
        .map_err(Error::Client)
}

/// State diagnostics identify endpoints without retaining packet or configuration values.
fn mismatch(command: &str, message: &str) -> Error {
    Error::StateMismatch {
        command: command.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reset_requires_populated_selected_counters_and_preserved_management_counters() {
        let before = EthernetCounters {
            driver_rx_byte: vec![140_000],
            driver_tx_byte: vec![140_000],
            ..EthernetCounters::default()
        };
        let after = EthernetCounters {
            driver_rx_byte: vec![150],
            driver_tx_byte: vec![150],
            ..EthernetCounters::default()
        };
        assert!(reset_effect(&before, &after));
        assert!(!reset_effect(&after, &after));
        assert!(!reset_effect(&before, &EthernetCounters::default()));
        assert!(!monotonic(&before, &after));
        assert!(monotonic(&after, &before));
    }
}
