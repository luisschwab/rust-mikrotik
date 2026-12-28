// SPDX-License-Identifier: MIT OR Apache-2.0

//! IPv4 TCP capture on the explicit owned bandwidth-peer link.
mod quick;
mod readback;

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::tool::BandwidthTestProgress;
use mikrotik_types::primitives::BandwidthTestStatus;
use tokio::time::sleep;
use tokio::time::timeout;

use super::CaptureProfile;
use super::missing;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::DiscoveryStatus;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::peer_configuration;
use crate::schema_audit::peers::record;
use crate::schema_audit::peers::warmup;

/// Exercise populated TCP capture views, scalar getters, save, cleanup, and reset.
///
/// Requires the owned two-guest Ethernet topology and its seeded bandwidth
/// account. Captures stay in bounded guest memory; saved files are removed.
/// Reports preserve field names and endpoint failures without packet payloads.
///
/// # Errors
///
/// Returns configuration or guest startup failures. Later command, decoding,
/// and postcondition failures remain alongside earlier evidence in the report.
pub async fn audit_sniffer_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    let (version, password) = peer_configuration(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let mut report = SchemaAuditReport::default();
    let mut commands = [Vec::new(), Vec::new()];
    let result = async {
        let mut clients = Vec::new();
        for name in ["peer-client", "peer-server"] {
            clients.push(
                scenario
                    .device(name)
                    .ok_or_else(|| missing("owned sniffer peer"))?
                    .client()
                    .await?,
            );
        }
        warmup(&clients[0], version, &mut report, &mut commands[0]).await?;
        for (index, client) in clients.iter().enumerate() {
            super::start_capture(client, version, CaptureProfile::Tcp, &mut report, &mut commands[index]).await?;
        }
        traffic(&clients[0], version, password, &mut report, &mut commands[0]).await?;
        sleep(Duration::from_secs(1)).await;
        for (index, client) in clients.iter().enumerate() {
            super::stop_capture(client, version, &mut report, &mut commands[index]).await?;
            readback::collect(client, version, &mut report, &mut commands[index]).await?;
            super::lifecycle::collect(client, version, &mut report, &mut commands[index]).await?;
        }
        let (client_commands, server_commands) = commands.split_at_mut(1);
        Box::pin(quick::collect(
            &clients[0],
            &clients[1],
            version,
            password,
            &mut report,
            &mut client_commands[0],
            &mut server_commands[0],
        ))
        .await?;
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
    for (index, commands) in commands.into_iter().enumerate() {
        report.inventories.push(CommandInventory {
            router: ["peer-client", "peer-server"][index].to_owned(),
            router_os_version: version.to_owned(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: Vec::new(),
            commands,
        });
    }
    Ok(report)
}

/// A completed controlled TCP exchange is required before inspecting its views.
async fn traffic(
    client: &Client,
    version: &str,
    password: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let command = "/tool/bandwidth-test";
    let attributes = [
        ("address", Some("192.0.2.2")),
        ("duration", Some("3s")),
        ("protocol", Some("tcp")),
        ("direction", Some("both")),
        ("connection-count", Some("1")),
        ("local-tx-speed", Some("100000")),
        ("remote-tx-speed", Some("100000")),
        ("random-data", Some("no")),
        ("user", Some("audit-bandwidth")),
        ("password", Some(password)),
    ];
    let raw = timeout(Duration::from_secs(20), client.call(command, &attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.to_owned(),
            duration: Duration::from_secs(20),
        })??;
    let rows = record::<BandwidthTestProgress>(report, version, command, &raw)?;
    if !rows
        .last()
        .is_some_and(|row| row.status == Some(BandwidthTestStatus::Done))
    {
        return Err(missing(command));
    }
    commands.push(evidence::<BandwidthTestProgress>(
        command,
        &raw,
        CommandExercise::Read { rows: raw.len() },
        1,
    ));
    Ok(())
}
