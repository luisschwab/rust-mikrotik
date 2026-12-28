// SPDX-License-Identifier: MIT OR Apache-2.0

//! Seed an owned finite stream and validate the actual configured rows.

use mikrotik_client::Client;
use mikrotik_types::api::tool::TrafficGeneratorPort;
use mikrotik_types::api::tool::TrafficGeneratorStream;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficTemplateAddress;
use mikrotik_types::api::tool::TrafficTemplateMacAddress;
use mikrotik_types::api::tool::TrafficTemplatePort;
use mikrotik_types::primitives::MacAddress;

use super::CommandCoverage;
use super::CommandExercise;
use super::SchemaAuditReport;
use super::call;
use super::evidence;
use super::failed;
use super::mutation;
use super::record;
use crate::Result;

/// Use the owned server MAC to route the generated packet back to its client.
pub(super) async fn configure(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let interfaces = call(server, "/interface/ethernet/print", &[]).await?;
    let mac = interfaces
        .iter()
        .find(|row| row.get("name").is_some_and(|name| name == "ether2"))
        .and_then(|row| row.get("mac-address"))
        .ok_or_else(|| failed("/interface/ethernet/print", "owned peer link has no MAC address"))?;
    let peer_mac: MacAddress = mac
        .parse()
        .map_err(|_| failed("/interface/ethernet/print", "invalid peer MAC address"))?;
    call(
        client,
        "/tool/traffic-generator/port/add",
        &[("name", Some("audit-runtime")), ("interface", Some("ether2"))],
    )
    .await?;
    let command = "/tool/traffic-generator/port/print";
    let raw = call(client, command, &[]).await?;
    let rows = record::<TrafficGeneratorPort>(report, version, command, &raw)?;
    if rows.len() != 1
        || rows[0].name.as_deref() != Some("audit-runtime")
        || rows[0].interface.as_deref() != Some("ether2")
        || rows[0].disabled != Some(false)
    {
        return Err(failed(command, "configured port differs from the owned link"));
    }
    commands.push(mutation("/tool/traffic-generator/port/add"));
    commands.push(evidence::<TrafficGeneratorPort>(
        command,
        &raw,
        CommandExercise::Read { rows: raw.len() },
        1,
    ));
    configure_packet(client, version, mac, peer_mac, report, commands).await?;
    super::templates::configure(client, version, report, commands).await?;
    call(
        client,
        "/tool/traffic-generator/stream/add",
        &[
            ("name", Some("audit-runtime")),
            ("port", Some("audit-runtime")),
            ("tx-template", Some("audit-runtime")),
            ("id", Some("1")),
            ("pps", Some("10")),
            ("packet-size", Some("128")),
            ("packet-count", Some("50")),
        ],
    )
    .await?;
    let command = "/tool/traffic-generator/stream/print";
    let raw = call(client, command, &[]).await?;
    let rows = record::<TrafficGeneratorStream>(report, version, command, &raw)?;
    if rows.len() != 1
        || rows[0].pps != Some(10)
        || rows[0].packet_size.as_deref() != Some("128")
        || rows[0].packet_count.as_deref() != Some("50")
        || rows[0].disabled != Some(false)
    {
        return Err(failed(
            command,
            "stream differs from the finite owned traffic parameters",
        ));
    }
    commands.push(mutation("/tool/traffic-generator/stream/add"));
    commands.push(evidence::<TrafficGeneratorStream>(
        command,
        &raw,
        CommandExercise::Read { rows: raw.len() },
        1,
    ));
    Ok(())
}

/// Verify the explicit Ethernet and UDP fields before generating any traffic.
async fn configure_packet(
    client: &Client,
    version: &str,
    mac: &str,
    peer_mac: MacAddress,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    call(
        client,
        "/tool/traffic-generator/packet-template/add",
        &[
            ("name", Some("audit-runtime")),
            ("port", Some("audit-runtime")),
            ("header-stack", Some("mac,ip,udp")),
            ("ip-src", Some("192.0.2.1")),
            ("ip-dst", Some("192.0.2.1")),
            ("mac-dst", Some(mac)),
            ("udp-src-port", Some("5000")),
            ("udp-dst-port", Some("5001")),
        ],
    )
    .await?;
    let command = "/tool/traffic-generator/packet-template/print";
    let raw = call(client, command, &[]).await?;
    let rows = record::<TrafficPacketTemplate>(report, version, command, &raw)?;
    if rows.len() != 1
        || rows[0].name.as_deref() != Some("audit-runtime")
        || rows[0].mac_dst.first().map(TrafficTemplateMacAddress::address) != Some(peer_mac)
        || rows[0].udp_src_port.first().map(TrafficTemplatePort::port) != Some(5000)
        || rows[0].udp_dst_port.first().map(TrafficTemplatePort::port) != Some(5001)
        || rows[0].ip_dst.first().map(TrafficTemplateAddress::as_str) != Some("192.0.2.1")
    {
        return Err(failed(command, "packet template differs from the owned return path"));
    }
    commands.push(mutation("/tool/traffic-generator/packet-template/add"));
    commands.push(evidence::<TrafficPacketTemplate>(
        command,
        &raw,
        CommandExercise::Read { rows: raw.len() },
        1,
    ));
    Ok(())
}
