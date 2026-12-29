// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capture owned traffic and verify runtime effects without retaining payloads.
mod lifecycle;
mod tcp;
use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::tool::Sniffer;
use mikrotik_types::api::tool::SnifferPacket;
use mikrotik_types::api::tool::SnifferProtocol;
use mikrotik_types::primitives::SnifferBufferSize;
use mikrotik_types::primitives::SnifferDirection;
use mikrotik_types::primitives::SnifferIpProtocol;
use mikrotik_types::primitives::SnifferIpv6EndpointFormat;
use mikrotik_types::primitives::SnifferMacProtocol;
pub use tcp::audit_sniffer_peer_schema;
use tokio::time::timeout;

use super::evidence;
use super::record;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;

/// Bound each finite capture command separately.
const DEADLINE: Duration = Duration::from_secs(10);

/// Start a bounded memory capture before owned prefix negotiation begins.
pub(super) async fn start(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    start_capture(client, version, CaptureProfile::Dhcpv6, report, commands).await
}

/// Select the explicit owned traffic and its capture header policy.
#[derive(Clone, Copy)]
enum CaptureProfile {
    /// Full `DHCPv6` packets, including IPv6 transport header fields.
    Dhcpv6,
    /// TCP header captures and IPv4 host/connection counters.
    Tcp,
}

/// Configure and verify either bounded owned traffic profile.
async fn start_capture(
    client: &Client,
    version: &str,
    profile: CaptureProfile,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let (protocol, ports, only_headers) = match profile {
        CaptureProfile::Dhcpv6 => ("udp", "546,547", false),
        CaptureProfile::Tcp => ("tcp", "2000", true),
    };
    let attributes = [
        ("filter-interface", Some("ether2")),
        ("filter-ip-protocol", Some(protocol)),
        ("filter-port", Some(ports)),
        ("memory-limit", Some("2048KiB")),
        ("only-headers", Some(if only_headers { "yes" } else { "no" })),
    ];
    call(client, "/tool/sniffer/set", &attributes).await?;
    let settings = settings(client, version, report, commands).await?;
    if settings.filter_interface.as_deref() != Some("ether2")
        || settings.filter_ip_protocol.as_deref() != Some(protocol)
        || !match profile {
            CaptureProfile::Dhcpv6 => dhcpv6_ports(&settings.filter_port),
            CaptureProfile::Tcp => {
                settings.filter_port.len() == 1 && matches!(settings.filter_port[0].as_str(), "2000" | "btserv")
            }
        }
        || settings.only_headers != Some(only_headers)
        || settings.memory_limit.map(SnifferBufferSize::bytes) != Some(2048 * 1024)
    {
        return Err(missing("/tool/sniffer/set"));
    }
    let mut entry = mutation("/tool/sniffer/set", 5);
    entry
        .verified_arguments
        .extend(attributes.iter().map(|(key, _)| (*key).to_owned()));
    commands.push(entry);
    call(client, "/tool/sniffer/start", &[]).await?;
    if settings_running(client, version, report, commands).await? != Some(true) {
        return Err(missing("/tool/sniffer/start"));
    }
    commands.push(mutation("/tool/sniffer/start", 1));
    Ok(())
}

/// Verify stopped capture metadata and matching per-protocol totals.
pub(super) async fn stop(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    stop_capture(client, version, report, commands).await?;
    let raw = call(client, "/tool/sniffer/packet/print", &[]).await?;
    let packets = record::<SnifferPacket>(report, version, "/tool/sniffer/packet/print", &raw)?;
    if !owned_exchange(&packets, version) {
        return Err(missing("/tool/sniffer/packet/print"));
    }
    commands.push(evidence::<SnifferPacket>(
        "/tool/sniffer/packet/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        4,
    ));
    commands.push(
        super::getters::probe(
            client,
            "/tool/sniffer/packet/print",
            &raw,
            &[
                "data",
                "interface",
                "size",
                "ip-packet-size",
                "src-address",
                "dst-address",
                "ip-protocol",
                "protocol",
                "time",
                "ttl",
            ],
        )
        .await,
    );
    let raw = call(client, "/tool/sniffer/protocol/print", &[]).await?;
    let totals = record::<SnifferProtocol>(report, version, "/tool/sniffer/protocol/print", &raw)?;
    if !matching_totals(&packets, &totals) {
        return Err(missing("/tool/sniffer/protocol/print"));
    }
    commands.push(evidence::<SnifferProtocol>(
        "/tool/sniffer/protocol/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        3,
    ));
    commands.push(
        super::getters::probe(
            client,
            "/tool/sniffer/protocol/print",
            &raw,
            &["bytes", "packets", "protocol", "share"],
        )
        .await,
    );
    Ok(())
}

/// Verify that capture stopped before inspecting stable counters.
async fn stop_capture(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    call(client, "/tool/sniffer/stop", &[]).await?;
    if settings_running(client, version, report, commands).await? != Some(false) {
        return Err(missing("/tool/sniffer/stop"));
    }
    commands.push(mutation("/tool/sniffer/stop", 1));
    Ok(())
}

/// Both directions must carry the expected transport ports on the owned link.
fn owned_exchange(packets: &[SnifferPacket], version: &str) -> bool {
    !packets.is_empty()
        && packets.iter().all(|row| {
            row.interface
                .as_ref()
                .is_some_and(|interface| interface.as_str() == "ether2")
                && row.protocol == Some(SnifferMacProtocol::Ipv6)
                && row.ip_protocol == Some(SnifferIpProtocol::Udp)
                && row.size.is_some_and(|size| size > 0)
                && [&row.src_address, &row.dst_address].into_iter().all(|address| {
                    address.as_ref().is_some_and(|address| {
                        let format = if version.starts_with('6') {
                            SnifferIpv6EndpointFormat::AddressOnly
                        } else {
                            SnifferIpv6EndpointFormat::InlinePort
                        };
                        address.resolve(format).is_ok_and(|address| {
                            address.address().is_ipv6()
                                && (version.starts_with('6') || matches!(address.port(), Some(546 | 547)))
                        })
                    })
                })
        })
        && [SnifferDirection::Rx, SnifferDirection::Tx]
            .iter()
            .all(|direction| packets.iter().any(|row| row.direction.as_ref() == Some(direction)))
}

/// Counts and bytes must reconcile with the captured packet buffer.
fn matching_totals(packets: &[SnifferPacket], totals: &[SnifferProtocol]) -> bool {
    let bytes = packets.iter().try_fold(0_u64, |sum, row| sum.checked_add(row.size?));
    bytes.is_some_and(|bytes| {
        totals.iter().any(|row| {
            row.protocol == Some(SnifferMacProtocol::Ipv6)
                && row.packets == u64::try_from(packets.len()).ok()
                && row.bytes == Some(bytes)
                && row.share.as_ref().is_some_and(|share| share.as_percent() == 100.0)
        })
    })
}

/// Return the typed capture running flag.
async fn settings_running(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<Option<bool>> {
    Ok(settings(client, version, report, commands).await?.running)
}

/// Preserve each settings read alongside its declared model fields.
async fn settings(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<Sniffer> {
    let raw = call(client, "/tool/sniffer/print", &[]).await?;
    let mut rows = record::<Sniffer>(report, version, "/tool/sniffer/print", &raw)?;
    if rows.len() != 1 {
        return Err(missing("/tool/sniffer/print"));
    }
    commands.push(evidence::<Sniffer>(
        "/tool/sniffer/print",
        &raw,
        CommandExercise::Read { rows: 1 },
        1,
    ));
    Ok(rows.remove(0))
}

/// An accepted call only becomes evidence after a typed postcondition passes.
fn mutation(command: &str, assertions: usize) -> CommandCoverage {
    let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Fixture);
    entry.assertions = assertions;
    entry.exercise = CommandExercise::ProbedMutation { assertions };
    entry
}

/// Preserve the exact finite command in timeout failures.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    timeout(DEADLINE, client.call(command, attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.to_owned(),
            duration: DEADLINE,
        })?
        .map_err(Error::Client)
}

/// Identify the postcondition whose evidence is missing.
fn missing(command: &str) -> Error {
    Error::Io(io::Error::other(format!(
        "{command}: owned packet capture postcondition is missing"
    )))
}

/// Service-name rendering must refer to the same two configured UDP ports.
fn dhcpv6_ports(ports: &[String]) -> bool {
    ports.len() == 2
        && ports
            .iter()
            .any(|port| matches!(port.as_str(), "546" | "dhcpv6-client"))
        && ports
            .iter()
            .any(|port| matches!(port.as_str(), "547" | "dhcpv6-server"))
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[derive(Deserialize)]
    struct Capture {
        router: String,
        command: String,
        rows: Vec<Row>,
    }

    #[test]
    fn actual_exchange_reconciles_and_incomplete_or_wrong_capture_fails() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-sniffer-ipv6.json"
        ))
        .unwrap();
        for router in ["peer-client", "peer-server"] {
            let rows = |command: &str| {
                &captures
                    .iter()
                    .find(|c| c.router == router && c.command == command)
                    .unwrap()
                    .rows
            };
            let packets =
                Client::decode_rows::<SnifferPacket>("/tool/sniffer/packet/print", rows("/tool/sniffer/packet/print"))
                    .unwrap();
            let mut totals = Client::decode_rows::<SnifferProtocol>(
                "/tool/sniffer/protocol/print",
                rows("/tool/sniffer/protocol/print"),
            )
            .unwrap();
            assert!(owned_exchange(&packets, "7.24.5"));
            assert!(matching_totals(&packets, &totals));
            assert!(!owned_exchange(&[], "7.24.5"));
            assert!(!owned_exchange(&packets[..1], "7.24.5"));
            totals[0].bytes = Some(1);
            assert!(!matching_totals(&packets, &totals));
            assert!(!matching_totals(&packets, &[]));
        }
    }

    #[tokio::test]
    async fn capture_credit_requires_running_and_stopped_readbacks() {
        let captures: Vec<CaptureSettings> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-sniffer-settings.json"
        ))
        .unwrap();
        let settings = "/tool/sniffer/print";
        for stopped in [true, false] {
            let router = Router::start(vec![
                Exchange::reply("/tool/sniffer/set", &[]),
                Exchange::rows(settings, &captures[0].rows),
                Exchange::reply("/tool/sniffer/start", &[]),
                Exchange::reply(settings, &[&["!re", "=running=true"]]),
                Exchange::reply("/tool/sniffer/stop", &[]),
                Exchange::reply(
                    settings,
                    &[&["!re", if stopped { "=running=false" } else { "=running=true" }]],
                ),
            ])
            .await;
            let client = router.client().await;
            let mut report = SchemaAuditReport::default();
            let mut commands = Vec::new();
            start_capture(&client, "6.49.22", CaptureProfile::Tcp, &mut report, &mut commands)
                .await
                .unwrap();
            let result = stop_capture(&client, "6.49.22", &mut report, &mut commands).await;
            assert_eq!(result.is_ok(), stopped);
            assert_eq!(commands.iter().any(|c| c.command == "/tool/sniffer/stop"), stopped);
            let requests = router.requests().await;
            assert!(requests[0].contains(&"=filter-port=2000".into()));
            assert!(requests[0].contains(&"=only-headers=yes".into()));
        }
    }

    #[derive(Deserialize)]
    struct CaptureSettings {
        rows: Vec<Row>,
    }
}
