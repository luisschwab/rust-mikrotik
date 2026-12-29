// SPDX-License-Identifier: MIT OR Apache-2.0

//! Live `IKEv2` and association controls confined to a runner-owned virtual link.
mod controls;
mod metadata;
mod readback;

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;

use super::topology;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::DiscoveryStatus;

/// Bound every finite API exchange independently of negotiation.
const CALL_DEADLINE: Duration = Duration::from_secs(15);

/// Keep independent native cohorts from repeating unrelated controls.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Every implemented live-peer contract.
    All,
    /// Disconnect and flush with protected traffic.
    Controls,
    /// Peer comment, setter, and reset metadata.
    Metadata,
}

/// Exercise live phase-one peers and protected traffic on the explicit `IPsec` pair.
///
/// Captures redact negotiated keys. Successful controls require new native SPI
/// identities and restored protected traffic, rather than empty acknowledgments.
///
/// # Errors
/// Returns invalid topology, startup, or connection errors. Runtime decoding and
/// contract failures remain in the returned report alongside earlier evidence.
pub async fn audit_ipsec_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit(config, Scope::All).await
}

/// Exercise active-peer metadata independently of disconnect and flush benchmarks.
///
/// # Errors
/// Returns configuration or startup errors; native contract failures remain in the report.
pub async fn audit_ipsec_metadata_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit(config, Scope::Metadata).await
}

/// Run disconnect and flush without repeating independent metadata contracts.
///
/// # Errors
/// Returns configuration or startup errors; runtime failures remain in the report.
pub async fn audit_ipsec_controls_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit(config, Scope::Controls).await
}

/// Both scopes share the positively established owned-tunnel precondition.
async fn audit(config: &ScenarioConfig, scope: Scope) -> Result<SchemaAuditReport> {
    let version = topology::version(config)?;
    if !config.devices.iter().all(|guest| {
        guest.bootstrap.iter().any(|step| {
            step.command == "/ip/ipsec/peer/add"
                && step
                    .attributes
                    .iter()
                    .any(|argument| argument.key == "name" && argument.value.as_deref() == Some("audit-live-ipsec"))
        })
    }) {
        return Err(mismatch(
            "/ip/ipsec/peer",
            "IPsec audit requires the explicit owned IPsec fixture",
        ));
    }
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let mut clients = Vec::new();
    for name in ["peer-client", "peer-server"] {
        clients.push(
            scenario
                .device(name)
                .ok_or_else(|| mismatch("/ip/ipsec", "missing owned role"))?
                .client()
                .await?,
        );
    }
    let mut report = SchemaAuditReport::default();
    let mut commands = [Vec::new(), Vec::new()];
    let result = async {
        let initial = readback::wait(&clients, version, &mut report, readback::Retirement::None).await?;
        readback::credit(&initial, &mut commands);
        if scope != Scope::Controls {
            metadata::exercise(&clients[1], version, &mut report, &mut commands[1]).await?;
        }
        if scope != Scope::Metadata {
            controls::exercise(&clients, version, initial, &mut report, &mut commands).await?;
        }
        Ok::<_, Error>(())
    }
    .await;
    if let Err(error) = result {
        report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.into(),
            router: "peer-client/peer-server".into(),
            message: error.to_string(),
        });
    }
    for (index, entries) in commands.into_iter().enumerate() {
        report.inventories.push(CommandInventory {
            router: ["peer-client", "peer-server"][index].into(),
            router_os_version: version.into(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: Vec::new(),
            commands: entries,
        });
    }
    Ok(report)
}

/// Preserve the exact failing endpoint without exposing response values.
fn mismatch(command: &str, message: &str) -> Error {
    Error::StateMismatch {
        command: command.into(),
        message: message.into(),
    }
}

/// Execute a finite request, retaining the native trap and command on failure.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    super::call_with_deadline(CALL_DEADLINE, client, command, attributes).await
}
