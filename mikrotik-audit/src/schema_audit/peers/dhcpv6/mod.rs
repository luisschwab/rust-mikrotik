// SPDX-License-Identifier: MIT OR Apache-2.0

//! Delegated `DHCPv6` prefixes and runtime controls on explicitly owned local peers.
mod control;
mod fixtures;
pub(in crate::schema_audit) mod packages;
mod readback;

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;

use super::topology::version as peer_version;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::DiscoveryStatus;

/// Server on the isolated owned link.
const SERVER: &str = "audit-live-dhcp6";
/// Finite documentation-prefix pool on the server.
const SOURCE_POOL: &str = "audit-dhcp6-source";
/// Dynamic pool populated by the owned client's delegated prefix.
const RECEIVED_POOL: &str = "audit-dhcp6-received";
/// Bound finite commands independently from protocol convergence.
const CALL_DEADLINE: Duration = Duration::from_secs(10);

/// Verify delegated prefixes, matching bindings, dynamic pools, and installed routes.
///
/// Requires the explicit two-guest topology. On v6, enables the installed IPv6
/// package and reboots only these disposable guests before configuring `ether2`.
/// Earlier evidence and exact command failures survive later fixture failures.
///
/// # Errors
///
/// Returns configuration or startup errors. API, decoding, and convergence
/// failures remain in the returned report.
pub async fn audit_dhcpv6_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    let version = peer_version(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let mut report = SchemaAuditReport::default();
    let mut commands = [Vec::new(), Vec::new()];
    let result = async {
        let mut clients = Vec::new();
        for (index, name) in ["peer-client", "peer-server"].into_iter().enumerate() {
            let guest = scenario
                .device(name)
                .ok_or_else(|| readback::missing("owned DHCPv6 peer"))?;
            clients.push(packages::activate(guest, version, &mut report, &mut commands[index]).await?);
        }
        for (index, client) in clients.iter().enumerate() {
            super::sniffer::start(client, version, &mut report, &mut commands[index]).await?;
        }
        fixtures::configure(&clients[0], &clients[1], version, &mut commands).await?;
        readback::collect(&clients[0], &clients[1], version, &mut report, &mut commands).await?;
        for (index, client) in clients.iter().enumerate() {
            super::sniffer::stop(client, version, &mut report, &mut commands[index]).await?;
        }
        Result::Ok(())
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

/// Preserve exact paths in finite command timeout failures.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    super::call_with_deadline(CALL_DEADLINE, client, command, attributes).await
}
