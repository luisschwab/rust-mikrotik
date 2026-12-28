// SPDX-License-Identifier: MIT OR Apache-2.0

//! Established owned BGP sessions and bidirectional prefix exchange.
mod advertisements;
mod control;
mod fixtures;
mod readback;
use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;

use super::topology::version as peer_version;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::DiscoveryStatus;

/// Limit each finite setup/read call separately from protocol convergence.
const CALL_DEADLINE: Duration = Duration::from_secs(10);
/// Owned fixture names do not refer to the management interface or default BGP instance.
const INSTANCE: &str = "audit-live-bgp";
/// One explicit connection on each isolated guest.
const PEER: &str = "audit-live-peer";
/// v7 network-origination address list.
const NETWORKS: &str = "audit-bgp-originate";

/// Establish BGP and exchange one documentation prefix in each direction.
///
/// Runs only on the explicitly configured, linked owned CHR peers. Session and
/// learned-route replies are strictly decoded; disabled configuration rows cannot
/// satisfy the live postconditions. Reports retain field names and failures.
///
/// # Errors
///
/// Returns configuration/startup errors. Command-local convergence or decoding
/// failures are retained with earlier evidence in the returned report.
pub async fn audit_bgp_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    let version = peer_version(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let mut report = SchemaAuditReport::default();
    let mut clients = Vec::new();
    for name in ["peer-client", "peer-server"] {
        let guest = scenario
            .device(name)
            .ok_or_else(|| Error::Io(io::Error::other("missing owned BGP peer")))?;
        clients.push(guest.client().await?);
    }
    for (index, client) in clients.iter().enumerate() {
        if let Err(error) = fixtures::configure(client, version, index).await {
            report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.to_owned(),
                router: ["peer-client", "peer-server"][index].to_owned(),
                message: error.to_string(),
            });
        }
        report.inventories.push(CommandInventory {
            router: ["peer-client", "peer-server"][index].to_owned(),
            router_os_version: version.to_owned(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: Vec::new(),
            commands: Vec::new(),
        });
    }
    if !report.target_failures.is_empty() {
        return Ok(report);
    }
    for (index, client) in clients.iter().enumerate() {
        let mut commands = Vec::new();
        if let Err(error) = readback::collect(client, version, index, &mut report, &mut commands).await {
            report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.to_owned(),
                router: ["peer-client", "peer-server"][index].to_owned(),
                message: error.to_string(),
            });
        }
        report.inventories[index].commands = commands;
    }
    if report.is_clean() {
        let mut commands = Vec::new();
        if let Err(error) = control::collect(&clients[0], version, &mut report, &mut commands).await {
            report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.to_owned(),
                router: "peer-client".to_owned(),
                message: error.to_string(),
            });
        }
        if report.is_clean()
            && version.starts_with('7')
            && let Err(error) = advertisements::collect(&clients[0], version, &mut report, &mut commands).await
        {
            report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.to_owned(),
                router: "peer-client".to_owned(),
                message: error.to_string(),
            });
        }
        report.inventories[0].commands.extend(commands);
    }
    Ok(report)
}

/// Bound API calls while preserving the exact command on timeout.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    super::call_with_deadline(CALL_DEADLINE, client, command, attributes).await
}
