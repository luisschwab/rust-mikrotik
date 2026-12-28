// SPDX-License-Identifier: MIT OR Apache-2.0

//! Active `PPPoE` sessions on explicitly owned virtual peers.
mod controls;
mod fixtures;
mod readback;
mod scan;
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

/// Private account and service on the disposable pair.
const USER: &str = "audit-pppoe";
/// Owned client interface name.
const CLIENT: &str = "audit-pppoe-client";
/// Every API exchange is finite, independently of convergence polling.
const CALL_DEADLINE: Duration = Duration::from_secs(15);

/// Discovery remains independent of established session-control coverage.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Contract {
    /// Authenticated sessions, runtime scalar getters and reconnect controls.
    Sessions,
    /// Matching native discovery identities and verified session restoration.
    Discovery,
}

/// Verify a fully connected `PPPoE` session and its typed runtime rows.
///
/// The explicit two-guest topology supplies only an owned Ethernet link.
/// Credentials remain inside the guest and response reports retain field names
/// and postconditions rather than raw data. Failures keep earlier evidence.
///
/// # Errors
///
/// Returns configuration, startup, or connection failures. Endpoint, decoding,
/// and convergence failures are retained in the returned report.
pub async fn audit_pppoe_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit_owned(config, Contract::Sessions).await
}

/// Discover an owned access concentrator and restore its authenticated session.
///
/// Matches the native service, actual server MAC address and live identity.
/// Empty acknowledgements remain failures without suppressing session controls.
///
/// # Errors
/// Returns configuration or startup failures. Native command, decoding, missing
/// discovery identities and restoration failures remain in the returned report.
pub async fn audit_pppoe_discovery_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit_owned(config, Contract::Discovery).await
}

/// Boot only one owned pair for the explicitly selected contract.
async fn audit_owned(config: &ScenarioConfig, contract: Contract) -> Result<SchemaAuditReport> {
    peer_version(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    audit_guest_scope(config, &scenario, contract).await
}

/// Run the contract on a pair whose baseline and cleanup are owned by the batch.
pub(super) async fn audit_guest(config: &ScenarioConfig, scenario: &Scenario) -> Result<SchemaAuditReport> {
    audit_guest_scope(config, scenario, Contract::Sessions).await
}

/// Keep failed discovery separate from already verified reusable peer contracts.
async fn audit_guest_scope(
    config: &ScenarioConfig,
    scenario: &Scenario,
    contract: Contract,
) -> Result<SchemaAuditReport> {
    let version = peer_version(config)?;
    let mut clients = Vec::new();
    for name in ["peer-client", "peer-server"] {
        let guest = scenario
            .device(name)
            .ok_or_else(|| Error::Io(io::Error::other("missing owned PPPoE peer")))?;
        clients.push(guest.client().await?);
    }
    let mut report = SchemaAuditReport::default();
    let mut commands = [Vec::new(), Vec::new()];
    let result = async {
        fixtures::configure(&clients[0], &clients[1]).await?;
        let session = readback::collect(&clients[0], &clients[1], version, &mut report, &mut commands).await?;
        if contract == Contract::Sessions {
            controls::exercise(&clients[0], &clients[1], version, session, &mut report, &mut commands).await
        } else {
            // A separate connection preserves session reads after a failed scan.
            let guest = scenario
                .device("peer-client")
                .ok_or_else(|| Error::Io(io::Error::other("missing owned PPPoE scan client")))?;
            let scan_client = guest.client().await?;
            if let Err(error) = scan::collect(&scan_client, &clients[1], version, &mut report, &mut commands[0]).await {
                scan::retain(&error, version, &mut report, &mut commands[0]);
            }
            // Restoration requires a fully authenticated native session, not an enable acknowledgement.
            readback::collect(&clients[0], &clients[1], version, &mut report, &mut commands).await?;
            Ok(())
        }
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

/// Preserve exact command context for timeout and transport failures.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    super::call_with_deadline(CALL_DEADLINE, client, command, attributes).await
}
