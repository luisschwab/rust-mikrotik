// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real IPv6 capture rows, including ambiguous unbracketed transport endpoints.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::Sniffer;
use mikrotik_types::api::tool::SnifferConnection;
use mikrotik_types::api::tool::SnifferHost;
use mikrotik_types::api::tool::SnifferPacket;
use mikrotik_types::api::tool::SnifferProtocol;
use mikrotik_types::api::tool::SnifferQuickPacket;
use mikrotik_types::api::tool::SnifferQuickProtocol;
use mikrotik_types::primitives::SnifferBufferSize;
use mikrotik_types::primitives::SnifferCounterPair;
use mikrotik_types::primitives::SnifferDirection;
use mikrotik_types::primitives::SnifferIpv6EndpointFormat;
use mikrotik_types::primitives::SnifferProtocolPort;
use mikrotik_types::primitives::SnifferTimestamp;
use mikrotik_types::primitives::SnifferTrafficShare;
use serde::de::DeserializeOwned;

#[path = "support/command_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled capture fields: {ignored:?}");
    typed
}

#[test]
fn capture_consumes_all_fields_and_preserves_transport_ports() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-sniffer-ipv6.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert!(!capture.rows.is_empty());
        for raw in capture.rows {
            if capture.command == "/tool/sniffer/packet/print" {
                let row: SnifferPacket = strict(&raw);
                for endpoint in [&row.src_address, &row.dst_address] {
                    let endpoint = endpoint
                        .as_ref()
                        .unwrap()
                        .resolve(SnifferIpv6EndpointFormat::InlinePort)
                        .unwrap();
                    assert!(endpoint.address().is_ipv6());
                    assert!(matches!(endpoint.port(), Some(546 | 547)));
                }
                assert_eq!(row.interface.unwrap().as_str(), "ether2");
                assert!(row.size.unwrap() >= row.ip_packet_size.unwrap());
                assert!(row.time.unwrap().as_duration() > Duration::ZERO);
            } else {
                assert_eq!(capture.command, "/tool/sniffer/protocol/print");
                let row: SnifferProtocol = strict(&raw);
                assert_eq!(row.packets, Some(9));
                assert_eq!(row.bytes, Some(1219));
                assert_eq!(row.share.unwrap().as_percent(), 100.0);
            }
        }
    }
}

#[test]
fn explicit_ipv6_formats_preserve_ports_and_reject_invalid_addresses() {
    let row = |protocol: &str, address: &str| {
        Row::from([
            ("ip-protocol".into(), protocol.into()),
            ("src-address".into(), address.into()),
        ])
    };
    let icmp: SnifferPacket = strict(&row("icmpv6", "2001:db8::546"));
    assert_eq!(
        icmp.src_address
            .unwrap()
            .resolve(SnifferIpv6EndpointFormat::AddressOnly)
            .unwrap()
            .port(),
        None
    );
    for address in ["fe80::1:546", "[fe80::1]:546", "192.0.2.1:546"] {
        let udp: SnifferPacket = strict(&row("udp", address));
        assert_eq!(
            udp.src_address
                .unwrap()
                .resolve(SnifferIpv6EndpointFormat::InlinePort)
                .unwrap()
                .port(),
            Some(546)
        );
    }
    for address in ["fe80::1:65536", "fe80::1:bad-port", "invalid:546"] {
        assert!(mikrotik_types::deserialize::<SnifferPacket>(&row("udp", address)).is_err());
    }
}

#[test]
fn v6_ipv6_rows_preserve_addresses_without_inventing_a_port() {
    let raw: Row = serde_json::from_str(include_str!("fixtures/chr-sniffer-v6-ipv6.json")).unwrap();
    let packet: SnifferPacket = strict(&raw);
    assert_eq!(packet.fp, Some(false));
    let source = packet.src_address.unwrap();
    let endpoint = source.resolve(SnifferIpv6EndpointFormat::AddressOnly).unwrap();
    assert_eq!(endpoint.address().to_string(), "fe80::52:ff:fe00:2");
    assert_eq!(endpoint.port(), None);
    // The same valid text has another interpretation; consumers must select the format explicitly.
    let inline = source.resolve(SnifferIpv6EndpointFormat::InlinePort).unwrap();
    assert_eq!(inline.address().to_string(), "fe80::52:ff:fe00");
    assert_eq!(inline.port(), Some(2));
}

#[test]
fn populated_tcp_packets_hosts_connections_and_protocol_ports_consume_all_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-sniffer-tcp.json")).unwrap();
    assert_eq!(captures.len(), 20);
    for capture in captures {
        for raw in capture.rows {
            match capture.command.as_str() {
                "/tool/sniffer/print" => {
                    let _: Sniffer = strict(&raw);
                }
                "/tool/sniffer/packet/print" => {
                    let row: SnifferPacket = strict(&raw);
                    assert_eq!(row.ip_header_size, Some(20));
                    assert!(
                        [row.src_address.as_ref(), row.dst_address.as_ref()]
                            .into_iter()
                            .any(|address| address
                                .unwrap()
                                .resolve(SnifferIpv6EndpointFormat::InlinePort)
                                .unwrap()
                                .port()
                                == Some(2000))
                    );

                    assert!(!row.tcp_flags.is_empty());
                }
                "/tool/sniffer/host/print" => {
                    let row: SnifferHost = strict(&raw);
                    assert!(row.address.unwrap().is_ipv4());
                    let (first, second) = row.total.unwrap().components();
                    assert!(first > 0 || second > 0);
                }
                "/tool/sniffer/connection/print" => {
                    let row: SnifferConnection = strict(&raw);
                    assert_eq!(
                        row.dst_address
                            .unwrap()
                            .resolve(SnifferIpv6EndpointFormat::InlinePort)
                            .unwrap()
                            .port(),
                        Some(2000)
                    );
                    assert!(row.mss.unwrap().components().0 > 0);
                }
                "/tool/sniffer/protocol/print" => {
                    let row: SnifferProtocol = strict(&raw);
                    assert!(row.packets.unwrap() > 0);
                    if let Some(port) = row.port {
                        assert!(port.port() > 0);
                    }
                }
                other => panic!("unexpected capture {other}"),
            }
        }
    }
}

#[test]
fn directional_counters_and_service_annotations_validate_wire_grammar() {
    let pair: SnifferCounterPair = "34293/35815".parse().unwrap();
    assert_eq!(pair.components(), (34293, 35815));
    assert_eq!(pair.to_string(), "34293/35815");
    for invalid in ["1", "1/2/3", "-1/2", "1/", "/2", "18446744073709551616/0"] {
        assert!(invalid.parse::<SnifferCounterPair>().is_err());
    }
    let port: SnifferProtocolPort = "2000 (btserv)".parse().unwrap();
    assert_eq!(port.port(), 2000);
    assert_eq!(port.to_string(), "2000 (btserv)");
    for invalid in ["65536", "2000 (", "2000 ()", "2000 (bad label)"] {
        assert!(invalid.parse::<SnifferProtocolPort>().is_err());
    }
}

#[test]
fn packet_payloads_are_private_and_unknown_fields_are_visible() {
    let raw = Row::from([("data".into(), "private-packet-authentication-material".into())]);
    let packet: SnifferPacket = strict(&raw);
    assert!(!format!("{packet:?}").contains("private-packet"));
    let public = serde_json::to_value(&packet).unwrap();
    assert!(public.get("data").is_none());
    let raw = Row::from([("future-packet-field".into(), "value".into())]);
    let mut ignored = Vec::new();
    let _: SnifferPacket = deserialize_with_ignored(&raw, |field| ignored.push(field.to_owned())).unwrap();
    assert_eq!(ignored, ["future-packet-field"]);
}

#[test]
fn timestamps_and_shares_validate_without_rounding_wire_values() {
    for (wire, nanos) in [("0.744", 744_000_000), ("0.000000001", 1), ("1", 1_000_000_000)] {
        let stamp: SnifferTimestamp = wire.parse().unwrap();
        assert_eq!(stamp.as_duration().as_nanos(), nanos);
        assert_eq!(stamp.to_string(), wire);
    }
    for wire in [
        "",
        "-1",
        "+1",
        "NaN",
        "1e2",
        "1.",
        ".1",
        "0.0000000001",
        "18446744073709551616",
    ] {
        assert!(wire.parse::<SnifferTimestamp>().is_err(), "accepted {wire}");
    }
    for wire in ["0", "37.25", "100"] {
        let share: SnifferTrafficShare = wire.parse().unwrap();
        assert_eq!(share.to_string(), wire);
    }
    for wire in ["NaN", "inf", "-0.1", "100.01", "bad"] {
        assert!(wire.parse::<SnifferTrafficShare>().is_err());
    }
}

#[test]
fn captured_size_limits_are_kibibytes_and_reject_conversion_overflow() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-sniffer-settings.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        for raw in capture.rows {
            let settings: Sniffer = strict(&raw);
            let memory = settings.memory_limit.unwrap();
            assert_eq!(memory.kibibytes(), 2048);
            assert_eq!(memory.bytes(), 2 * 1024 * 1024);
            assert_eq!(memory.to_string(), "2048");
            assert_eq!(settings.file_limit.unwrap().bytes(), 1000 * 1024);
            assert_eq!(settings.filter_port, ["btserv"]);
        }
    }
    for value in ["-1", "bad", "2048KiB", "18014398509481984", "18446744073709551615"] {
        assert!(value.parse::<SnifferBufferSize>().is_err());
    }
}

#[test]
fn quick_snapshot_rows_decode_arrows_and_do_not_imply_unique_packets() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-sniffer-quick.json")).unwrap();
    assert_eq!(captures.len(), 2);
    let mut sections = BTreeSet::new();
    let mut packet_numbers = BTreeSet::new();
    let mut rx = false;
    let mut tx = false;
    assert!(captures[1].rows.is_empty(), "v7 captured no API stream rows");
    for raw in &captures[0].rows {
        let row: SnifferQuickPacket = strict(raw);
        sections.insert(row.section.unwrap());
        packet_numbers.insert(row.num.unwrap());
        assert_eq!(row.protocol, Some(SnifferQuickProtocol::Ipv4Tcp));
        assert_eq!(row.interface.unwrap().as_str(), "ether2");
        assert_eq!(row.fp, Some(false));
        assert!(row.size.unwrap() >= 60);
        rx |= row.direction == Some(SnifferDirection::Rx);
        tx |= row.direction == Some(SnifferDirection::Tx);
    }
    assert!(rx && tx);
    assert!(sections.len() > 1);
    assert!(packet_numbers.len() < captures[0].rows.len());
}

#[test]
fn quick_payloads_are_private_and_unknown_fields_remain_visible() {
    let raw = Row::from([
        ("data".into(), "private-frame-bytes".into()),
        ("dir".into(), "<-".into()),
        ("protocol".into(), "future:transport".into()),
    ]);
    let row: SnifferQuickPacket = strict(&raw);
    assert_eq!(row.direction, Some(SnifferDirection::Rx));
    assert_eq!(
        row.protocol,
        Some(SnifferQuickProtocol::Unknown("future:transport".into()))
    );
    assert!(!format!("{row:?}").contains("private-frame-bytes"));
    assert!(!serde_json::to_string(&row).unwrap().contains("private-frame-bytes"));
    let mut ignored = Vec::new();
    let _: SnifferQuickPacket =
        deserialize_with_ignored(&Row::from([("future-field".into(), "value".into())]), |field| {
            ignored.push(field.to_owned());
        })
        .unwrap();
    assert_eq!(ignored, ["future-field"]);
}

#[test]
fn v7_expanded_quick_rows_consume_ip_headers_and_tcp_flags() {
    let raw: Row = serde_json::from_str(include_str!("fixtures/chr-sniffer-quick-v7-expanded.json")).unwrap();
    let row: SnifferQuickPacket = strict(&raw);
    assert_eq!(row.section, Some(0));
    assert_eq!(row.ip_packet_size, Some(102));
    assert_eq!(row.ip_header_size, Some(20));
    assert_eq!(row.ttl, Some(64));
    assert_eq!(row.ecn, Some(0));
    assert_eq!(row.dscp, Some(0));
    assert_eq!(row.tcp_flags.len(), 2);
}
