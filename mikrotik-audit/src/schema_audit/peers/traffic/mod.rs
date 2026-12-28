// SPDX-License-Identifier: MIT OR Apache-2.0

//! Finite traffic-generator configuration, runtime, statistics, and getters.
mod fixtures;
mod getters;
mod templates;

use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_qemu_runner::TrafficGenerationActivation;
use mikrotik_types::api::tool::TrafficGenerator;
use mikrotik_types::api::tool::TrafficGeneratorLatencyDistribution;
use mikrotik_types::api::tool::TrafficGeneratorStatistics;
use tokio::time::sleep;
use tokio::time::timeout;

use super::CommandCoverage;
use super::CommandExercise;
use super::CommandInventory;
use super::DiscoveryStatus;
use super::SchemaAuditReport;
use super::SchemaTargetFailure;
use super::evidence;
use super::peer_configuration;
use super::record;
use crate::Error;
use crate::Result;
use crate::schema_audit::peers::single_mutation as mutation;

/// Exercise traffic generation only over the explicitly owned peer Ethernet link.
///
/// The client emits ten 128-byte packets per second with a finite packet limit.
/// The server routes them back to the client fixture address. v7 configurations
/// must explicitly enable owned-guest traffic-generation activation; v6 retains
/// its stock device mode. Reports retain field names and command postconditions.
///
/// # Errors
///
/// Returns configuration and startup errors. Runtime, decoding, and postcondition
/// failures remain in the report; getter discrepancies remain failed probes.
pub async fn audit_traffic_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    let (version, _password) = peer_configuration(config)?;
    if version.starts_with('7')
        && config
            .devices
            .iter()
            .any(|guest| guest.name == "peer-client" && guest.traffic_generation != TrafficGenerationActivation::Enable)
    {
        return Err(failed(
            "/tool/traffic-generator",
            "v7 peer manifest must explicitly activate traffic generation",
        ));
    }
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device("peer-client")
        .ok_or_else(|| failed("/tool/traffic-generator", "missing owned client"))?;
    let server = scenario
        .device("peer-server")
        .ok_or_else(|| failed("/tool/traffic-generator", "missing owned server"))?;
    let client = guest.client().await?;
    let server = server.client().await?;
    let mut report = SchemaAuditReport::default();
    let mut commands = Vec::new();
    if let Err(error) = Box::pin(collect(&client, &server, version, &mut report, &mut commands)).await {
        report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.to_owned(),
            router: guest.name().to_owned(),
            message: error.to_string(),
        });
    }
    report.inventories.push(CommandInventory {
        router: guest.name().to_owned(),
        router_os_version: version.to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands,
    });
    Ok(report)
}

/// Require completed quick traffic, explicit start/stop states, and populated counters.
async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    fixtures::configure(client, server, version, report, commands).await?;
    let quick = "/tool/traffic-generator/quick";
    let raw = call(client, quick, &[("duration", Some("2s"))]).await?;
    let rows = record::<TrafficGeneratorStatistics>(report, version, quick, &raw)?;
    if !rows.iter().any(|row| row.tx_packet.is_some_and(|packets| packets > 0)) {
        return Err(failed(quick, "finite quick test did not transmit packets"));
    }
    commands.push(evidence::<TrafficGeneratorStatistics>(
        quick,
        &raw,
        CommandExercise::Sampled { rows: raw.len() },
        1,
    ));
    call(client, "/tool/traffic-generator/start", &[]).await?;
    running(client, version, true, report).await?;
    commands.push(mutation("/tool/traffic-generator/start"));
    sleep(Duration::from_secs(3)).await;
    call(client, "/tool/traffic-generator/stop", &[]).await?;
    running(client, version, false, report).await?;
    commands.push(mutation("/tool/traffic-generator/stop"));
    for section in ["port", "stream", "raw"] {
        let command = format!("/tool/traffic-generator/stats/{section}/print");
        let raw = call(client, &command, &[]).await?;
        let rows = record::<TrafficGeneratorStatistics>(report, version, &command, &raw)?;
        if !rows.iter().any(|row| row.tx_packet.is_some_and(|packets| packets > 0)) {
            return Err(failed(&command, "runtime statistics contain no transmitted packets"));
        }
        commands.push(evidence::<TrafficGeneratorStatistics>(
            &command,
            &raw,
            CommandExercise::Read { rows: raw.len() },
            1,
        ));
        commands.push(getters::probe(client, &command, &raw).await);
    }
    let command = "/tool/traffic-generator/stats/latency-distribution/print";
    let raw = call(client, command, &[]).await?;
    let rows = record::<TrafficGeneratorLatencyDistribution>(report, version, command, &raw)?;
    if rows.is_empty() {
        return Err(failed(command, "no typed histogram buckets"));
    }
    commands.push(evidence::<TrafficGeneratorLatencyDistribution>(
        command,
        &raw,
        CommandExercise::Read { rows: raw.len() },
        1,
    ));
    commands.push(getters::probe(client, command, &raw).await);
    Ok(())
}

/// Check actual generator state after each transition without storing field values.
async fn running(client: &Client, version: &str, expected: bool, report: &mut SchemaAuditReport) -> Result<()> {
    let command = "/tool/traffic-generator/print";
    let raw = call(client, command, &[]).await?;
    let rows = record::<TrafficGenerator>(report, version, command, &raw)?;
    if rows.len() != 1 || rows[0].running != Some(expected) {
        return Err(failed(command, "running state differs from the requested transition"));
    }
    Ok(())
}

/// Bound every finite generator operation separately from guest startup.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    timeout(Duration::from_secs(15), client.call(command, attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.to_owned(),
            duration: Duration::from_secs(15),
        })?
        .map_err(Error::Client)
}

/// Retain exact command context without exposing response values.
fn failed(command: &str, message: &str) -> Error {
    Error::Io(io::Error::other(format!("{command}: {message}")))
}
