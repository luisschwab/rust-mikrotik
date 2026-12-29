// SPDX-License-Identifier: MIT OR Apache-2.0

//! Active DHCP negotiation and lease controls on explicitly owned virtual peers.
mod argument;
mod control;
mod fixtures;
mod readback;
mod reconfigure;
mod static_lease;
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

/// Owned DHCP server name on the isolated link.
const SERVER: &str = "audit-live-dhcp";
/// Client hostname supplied through DHCP option 12.
const HOSTNAME: &str = "audit-dhcp-client";
/// Finite API calls are bounded independently from protocol convergence.
const CALL_DEADLINE: Duration = Duration::from_secs(10);

/// Verify active bindings and received options against an owned DHCP server.
///
/// Requires the explicit two-guest topology. Configuration and runtime controls
/// target only its `ether2` link. The returned report stores field names and
/// command-local failures, retaining earlier evidence if later checks fail.
///
/// # Errors
///
/// Returns configuration or guest-startup errors. Command, decoding, and
/// convergence failures remain in the returned report.
pub async fn audit_dhcp_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    peer_version(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    audit_guest(config, &scenario).await
}

/// Run the contract on a pair whose baseline and cleanup are owned by the batch.
pub(super) async fn audit_guest(config: &ScenarioConfig, scenario: &Scenario) -> Result<SchemaAuditReport> {
    let version = peer_version(config)?;
    let mut clients = Vec::new();
    for name in ["peer-client", "peer-server"] {
        let guest = scenario
            .device(name)
            .ok_or_else(|| Error::Io(io::Error::other("missing owned DHCP peer")))?;
        clients.push(guest.client().await?);
    }
    let mut report = SchemaAuditReport::default();
    let mut commands = [Vec::new(), Vec::new()];
    let result = async {
        fixtures::configure(&clients[0], &clients[1], version).await?;
        readback::collect(&clients[0], &clients[1], version, &mut report, &mut commands).await
    }
    .await;
    if let Err(error) = result {
        report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.to_owned(),
            router: "peer-client/peer-server".to_owned(),
            message: error.to_string(),
        });
    }
    for (index, entries) in commands.into_iter().enumerate() {
        report.inventories.push(CommandInventory {
            router: ["peer-client", "peer-server"][index].to_owned(),
            router_os_version: version.to_owned(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: Vec::new(),
            commands: entries,
        });
    }
    Ok(report)
}

/// Bound each command and preserve its exact path in timeout errors.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    super::call_with_deadline(CALL_DEADLINE, client, command, attributes).await
}
