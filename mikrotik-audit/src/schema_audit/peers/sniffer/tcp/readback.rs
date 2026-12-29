// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reconcile populated TCP views with the owned link and captured frame totals.

use mikrotik_client::Client;
use mikrotik_types::api::tool::SnifferConnection;
use mikrotik_types::api::tool::SnifferHost;
use mikrotik_types::api::tool::SnifferPacket;
use mikrotik_types::api::tool::SnifferProtocol;
use mikrotik_types::primitives::SnifferDirection;
use mikrotik_types::primitives::SnifferIpProtocol;
use mikrotik_types::primitives::SnifferIpv6EndpointFormat;
use mikrotik_types::primitives::SnifferMacProtocol;
use serde::de::DeserializeOwned;

use super::super::call;
use super::super::missing;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::getters;
use crate::schema_audit::peers::record;

/// Require the owned exchange in every populated view and probe its stable scalars.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let packets = rows::<SnifferPacket>(
        client,
        version,
        "/tool/sniffer/packet/print",
        &[
            "data",
            "size",
            "ip-header-size",
            "ip-packet-size",
            "identification",
            "fragment-offset",
            "protocol",
            "ip-protocol",
            "src-address",
            "dst-address",
            "interface",
            "time",
            "ttl",
        ],
        report,
        commands,
    )
    .await?;
    let frame_bytes = packets.iter().try_fold(0_u64, |sum, row| sum.checked_add(row.size?));
    if !owned_packets(&packets) {
        return Err(missing("/tool/sniffer/packet/print"));
    }
    let frame_bytes = frame_bytes.ok_or_else(|| missing("/tool/sniffer/packet/print"))?;
    let hosts = rows::<SnifferHost>(
        client,
        version,
        "/tool/sniffer/host/print",
        &["address", "total"],
        report,
        commands,
    )
    .await?;
    if !matching_hosts(&hosts, frame_bytes) {
        return Err(missing("/tool/sniffer/host/print"));
    }
    let connections = rows::<SnifferConnection>(
        client,
        version,
        "/tool/sniffer/connection/print",
        &["active", "src-address", "dst-address", "bytes", "mss", "resends"],
        report,
        commands,
    )
    .await?;
    if !completed_connection(&connections) {
        return Err(missing("/tool/sniffer/connection/print"));
    }
    let totals = rows::<SnifferProtocol>(
        client,
        version,
        "/tool/sniffer/protocol/print",
        &["bytes", "packets", "protocol", "ip-protocol", "port", "share"],
        report,
        commands,
    )
    .await?;
    if !totals.iter().any(|row| {
        row.protocol == Some(SnifferMacProtocol::Ipv4)
            && row.ip_protocol.is_none()
            && row.port.is_none()
            && row.bytes == Some(frame_bytes)
            && row.packets == u64::try_from(packets.len()).ok()
    }) {
        return Err(missing("/tool/sniffer/protocol/print"));
    }
    Ok(())
}

/// Strict row reads retain their field evidence even if a later profile assertion fails.
async fn rows<T: DeserializeOwned>(
    client: &Client,
    version: &str,
    command: &str,
    properties: &[&str],
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<Vec<T>> {
    let raw = call(client, command, &[]).await?;
    let rows = record::<T>(report, version, command, &raw)?;
    if rows.is_empty() {
        return Err(missing(command));
    }
    commands.push(evidence::<T>(
        command,
        &raw,
        CommandExercise::Read { rows: rows.len() },
        1,
    ));
    commands.push(getters::probe(client, command, &raw, properties).await);
    Ok(rows)
}

/// Filtered frames must use the expected addresses, TCP port, interface, and directions.
fn owned_packets(packets: &[SnifferPacket]) -> bool {
    !packets.is_empty()
        && packets.iter().all(|row| {
            row.interface
                .as_ref()
                .is_some_and(|interface| interface.as_str() == "ether2")
                && row.protocol == Some(SnifferMacProtocol::Ipv4)
                && row.ip_protocol == Some(SnifferIpProtocol::Tcp)
                && row
                    .src_address
                    .as_ref()
                    .zip(row.dst_address.as_ref())
                    .is_some_and(|(source, destination)| {
                        source
                            .resolve(SnifferIpv6EndpointFormat::AddressOnly)
                            .ok()
                            .zip(destination.resolve(SnifferIpv6EndpointFormat::AddressOnly).ok())
                            .is_some_and(|(source, destination)| {
                                let source_ip = source.address().to_string();
                                let destination_ip = destination.address().to_string();
                                matches!(
                                    (source_ip.as_str(), destination_ip.as_str()),
                                    ("192.0.2.1", "192.0.2.2") | ("192.0.2.2", "192.0.2.1")
                                ) && (source.port() == Some(2000) || destination.port() == Some(2000))
                            })
                    })
        })
        && [SnifferDirection::Rx, SnifferDirection::Tx]
            .iter()
            .all(|direction| packets.iter().any(|row| row.direction.as_ref() == Some(direction)))
}

/// Each endpoint accounts for every captured frame, in its view's directional order.
fn matching_hosts(hosts: &[SnifferHost], frame_bytes: u64) -> bool {
    ["192.0.2.1", "192.0.2.2"].into_iter().all(|address| {
        hosts.iter().any(|row| {
            row.address.is_some_and(|ip| ip.to_string() == address)
                && row.total.is_some_and(|total| {
                    let (first, second) = total.components();
                    first.checked_add(second) == Some(frame_bytes)
                })
        })
    })
}

/// A SYN-only attempt with zero TCP payload cannot satisfy the connection fixture.
fn completed_connection(rows: &[SnifferConnection]) -> bool {
    rows.iter().any(|row| {
        row.active == Some(false)
            && row.bytes.is_some_and(|bytes| {
                let (first, second) = bytes.components();
                first > 0 && second > 0
            })
            && row.mss.is_some_and(|mss| {
                let (first, second) = mss.components();
                first > 0 && second > 0
            })
    })
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        router: String,
        command: String,
        rows: Vec<Row>,
    }

    #[test]
    fn completed_capture_reconciles_but_unanswered_v6_syns_do_not() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../../mikrotik-types/tests/fixtures/chr-sniffer-tcp.json"
        ))
        .unwrap();
        for version in ["6.49.22", "7.24.5"] {
            for router in ["peer-client", "peer-server"] {
                let raw = |command: &str| {
                    &captures
                        .iter()
                        .find(|c| c.router_os_version == version && c.router == router && c.command == command)
                        .unwrap()
                        .rows
                };
                let packets = Client::decode_rows::<SnifferPacket>(
                    "/tool/sniffer/packet/print",
                    raw("/tool/sniffer/packet/print"),
                )
                .unwrap();
                let hosts =
                    Client::decode_rows::<SnifferHost>("/tool/sniffer/host/print", raw("/tool/sniffer/host/print"))
                        .unwrap();
                let connections = Client::decode_rows::<SnifferConnection>(
                    "/tool/sniffer/connection/print",
                    raw("/tool/sniffer/connection/print"),
                )
                .unwrap();
                let bytes = packets.iter().map(|row| row.size.unwrap()).sum();
                assert_eq!(owned_packets(&packets), version == "7.24.5");
                assert_eq!(matching_hosts(&hosts, bytes), version == "7.24.5");
                assert_eq!(completed_connection(&connections), version == "7.24.5");
                assert!(!matching_hosts(&hosts, 1));
            }
        }
    }
    #[test]
    fn warmed_routes_produce_completed_owned_tcp_on_both_heads() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../../mikrotik-types/tests/fixtures/chr-sniffer-tcp-completed.json"
        ))
        .unwrap();
        for version in ["6.49.22", "7.24.5"] {
            for router in ["peer-client", "peer-server"] {
                let raw = |command: &str| {
                    &captures
                        .iter()
                        .find(|capture| {
                            capture.router_os_version == version
                                && capture.router == router
                                && capture.command == command
                        })
                        .unwrap()
                        .rows
                };
                let packets = Client::decode_rows::<SnifferPacket>(
                    "/tool/sniffer/packet/print",
                    raw("/tool/sniffer/packet/print"),
                )
                .unwrap();
                let hosts =
                    Client::decode_rows::<SnifferHost>("/tool/sniffer/host/print", raw("/tool/sniffer/host/print"))
                        .unwrap();
                let connections = Client::decode_rows::<SnifferConnection>(
                    "/tool/sniffer/connection/print",
                    raw("/tool/sniffer/connection/print"),
                )
                .unwrap();
                assert!(owned_packets(&packets), "{version} {router}");
                assert!(matching_hosts(
                    &hosts,
                    packets.iter().map(|packet| packet.size.unwrap()).sum()
                ));
                assert!(completed_connection(&connections));
            }
        }
    }
}
