// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured finite traffic-generator progress and populated statistics on CHR.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::TcpFlag;
use mikrotik_types::api::tool::TrafficGenerator;
use mikrotik_types::api::tool::TrafficGeneratorLatencyDistribution;
use mikrotik_types::api::tool::TrafficGeneratorPort;
use mikrotik_types::api::tool::TrafficGeneratorStatistics;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;
use mikrotik_types::api::tool::TrafficTemplateMacAddress;
use mikrotik_types::api::tool::TrafficTemplatePort;
use mikrotik_types::api::tool::TrafficTemplateRandomRange;
use mikrotik_types::primitives::TrafficGeneratorLatency;
use mikrotik_types::primitives::TrafficGeneratorLatencyRange;
use mikrotik_types::primitives::TrafficGeneratorLossRatio;
use serde::de::DeserializeOwned;
use serde_json::json;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled traffic-generator fields: {ignored:?}");
    value
}

#[test]
fn runtime_captures_consume_all_template_progress_and_statistics_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-traffic-runtime.json")).unwrap();
    assert_eq!(captures.len(), 17);
    let mut signed_loss_observed = false;
    let mut latency_observed = false;
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        for raw in capture.rows {
            match capture.command.as_str() {
                "/tool/traffic-generator/packet-template/print" => {
                    let row = strict::<TrafficPacketTemplate>(&raw);
                    assert_eq!(row.mac_dst.len(), 1);
                    assert!(row.mac_dst[0].mask().is_some());
                    assert_eq!(row.udp_src_port[0].port(), 5000);
                    assert_eq!(row.udp_dst_port[0].port(), 5001);
                    assert_eq!(row.assumed_udp_checksum, [0]);
                }
                "/tool/traffic-generator/port/print" => {
                    strict::<TrafficGeneratorPort>(&raw);
                }
                "/tool/traffic-generator/print" => {
                    let row = strict::<TrafficGenerator>(&raw);
                    assert_eq!(row.running, Some(false));
                    assert!(row.latency_distribution_measure_interval.is_some());
                }
                "/tool/traffic-generator/stats/latency-distribution/print" => {
                    let row = strict::<TrafficGeneratorLatencyDistribution>(&raw);
                    assert!(row.latency.is_some());
                    assert!(row.share.is_some());
                }
                _ => {
                    let row = strict::<TrafficGeneratorStatistics>(&raw);
                    assert!(row.seq.is_some());
                    assert!(row.lost_ratio.is_some());
                    signed_loss_observed |= row.lost_byte.is_some_and(|bytes| bytes < 0);
                    latency_observed |= row.lat_min.is_some();
                }
            }
        }
    }
    assert!(signed_loss_observed);
    assert!(latency_observed);
}

#[test]
fn traffic_measurements_preserve_fractional_units_padding_and_masks() {
    let latency: TrafficGeneratorLatency = "382.us".parse().unwrap();
    assert_eq!(latency.duration(), Duration::from_micros(382));
    assert_eq!(serde_json::to_value(latency).unwrap(), json!("382.us"));
    let range: TrafficGeneratorLatencyRange = "992.ns-1.01us".parse().unwrap();
    assert_eq!(range.minimum(), Duration::from_nanos(992));
    assert_eq!(range.maximum(), Duration::from_nanos(1010));
    let loss: TrafficGeneratorLossRatio = " 100.000%".parse().unwrap();
    assert!((loss.as_percent() - 100.0).abs() < f64::EPSILON);
    assert_eq!(serde_json::to_value(loss).unwrap(), json!(" 100.000%"));
    let mac: TrafficTemplateMacAddress = "02:52:00:01:00:02/FF:FF:FF:FF:FF:FF".parse().unwrap();
    assert!(mac.mask().is_some());
    assert_eq!(
        serde_json::to_value(mac).unwrap(),
        json!("02:52:00:01:00:02/FF:FF:FF:FF:FF:FF")
    );
    let port: TrafficTemplatePort = "5000-5003".parse().unwrap();
    assert_eq!(port.port(), 5000);
    assert_eq!(port.end_port(), 5003);
    assert_eq!(serde_json::to_value(port).unwrap(), json!("5000-5003"));
    let singleton: TrafficTemplatePort = "65535".parse().unwrap();
    assert_eq!(singleton.end_port(), u16::MAX);
    for invalid in ["65536", "5000/FFFF", "-1", "5000-", "5003-5000", "0-65536", "1-2-3"] {
        assert!(invalid.parse::<TrafficTemplatePort>().is_err());
    }
    for invalid in ["NaNus", "-1ms", "never"] {
        assert!(invalid.parse::<TrafficGeneratorLatency>().is_err());
    }
    for invalid in ["1ms-1us", "0-infinityns", "0-1ns-2ns"] {
        assert!(invalid.parse::<TrafficGeneratorLatencyRange>().is_err());
    }
    assert!("NaN%".parse::<TrafficGeneratorLossRatio>().is_err());
    assert!("-90.000%".parse::<TrafficGeneratorLossRatio>().unwrap().as_percent() < 0.0);
    assert!(serde_json::from_value::<TrafficGeneratorStatistics>(json!({"seq":"unknown"})).is_err());
    assert!(serde_json::from_value::<TrafficGeneratorStatistics>(json!({"tx-packet":"-1"})).is_err());
}

#[test]
fn captured_nested_templates_consume_all_fields_and_validate_port_ranges() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-traffic-nested-templates.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        assert_eq!(capture.command, "/tool/traffic-generator/packet-template/print");
        assert_eq!(capture.rows.len(), 1);
        let row = strict::<TrafficPacketTemplate>(&capture.rows[0]);
        assert_eq!(row.header_stack.as_deref(), Some("mac,ip,ip,udp"));
        assert_eq!(row.ip_src.len(), 2);
        assert_eq!(row.ip_dst.len(), 2);
        assert_eq!(row.assumed_ip_ttl, [64, 64]);
        assert_eq!(row.assumed_mac_dst.len(), 1);
        assert_eq!(row.udp_src_port[0].port(), 5000);
        assert_eq!(row.udp_src_port[0].end_port(), 5003);
        assert_eq!(row.udp_dst_port[0].port(), 5001);
        assert_eq!(row.udp_dst_port[0].end_port(), 5010);
        assert_eq!(
            serde_json::from_value::<TrafficPacketTemplate>(serde_json::to_value(&row).unwrap()).unwrap(),
            row
        );
    }
}

#[test]
fn generated_raw_packets_preserve_nested_offsets_and_randomization_bounds() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-traffic-generated-raw.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert_eq!(capture.command, "/tool/traffic-generator/raw-packet-template/print");
        let row = strict::<TrafficRawPacketTemplate>(&capture.rows[0]);
        assert_eq!(row.dynamic, Some(true));
        assert_eq!(row.ip_header_offset, [14, 34]);
        assert_eq!(row.udp_header_offset, [54]);
        assert_eq!(row.udp_compute_checksum, Some(false));
        assert_eq!(row.random_ranges.len(), 2);
        assert_eq!(row.random_ranges[0].offset(), 54);
        assert_eq!(row.random_ranges[0].bits(), 16);
        assert_eq!(row.random_ranges[0].minimum(), 5000);
        assert_eq!(row.random_ranges[0].maximum(), 5003);
        assert_eq!(row.random_ranges[1].maximum(), 5010);
        assert_eq!(
            serde_json::from_value::<TrafficRawPacketTemplate>(serde_json::to_value(&row).unwrap()).unwrap(),
            row
        );
    }
    for invalid in [
        "54:0:1-2",
        "54:129:1-2",
        "54:16:5003-5000",
        "54:16:0-65536",
        "-1:16:1-2",
        "54:16:+1-2",
        "54:16:1-2-3",
    ] {
        assert!(invalid.parse::<TrafficTemplateRandomRange>().is_err(), "{invalid}");
    }
}

#[test]
fn captured_vlan_ipv6_and_tcp_templates_consume_all_explicit_header_fields() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-traffic-packet-variants.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert_eq!(capture.rows.len(), 3);
        for raw in capture.rows {
            if capture.command == "/tool/traffic-generator/packet-template/print" {
                let row = strict::<TrafficPacketTemplate>(&raw);
                match row.name.as_deref().unwrap() {
                    "audit-vlan" => {
                        assert_eq!(row.vlan_id, [123]);
                        assert_eq!(row.vlan_priority, [3]);
                        assert_eq!(row.ip_ttl, [63]);
                        assert_eq!(row.ip_dscp, [8]);
                        assert_eq!(row.ip_id, [42]);
                        assert_eq!(row.udp_checksum, [123]);
                        assert_eq!(row.mac_src.len(), 1);
                    }
                    "audit-ipv6" => {
                        assert_eq!(row.ipv6_src[0].as_str(), "2001:db8::1/128");
                        assert_eq!(row.ipv6_dst[0].as_str(), "2001:db8::2/128");
                        assert_eq!(row.ipv6_flow_label, [42]);
                        assert_eq!(row.ipv6_hop_limit, [63]);
                        assert_eq!(row.ipv6_traffic_class, [8]);
                        assert_eq!(row.ipv6_next_header, ["udp"]);
                    }
                    "audit-tcp" => {
                        assert_eq!(row.tcp_src_port[0].end_port(), 5003);
                        assert_eq!(row.tcp_dst_port[0].port(), 5001);
                        assert_eq!(row.tcp_flags, [TcpFlag::Syn, TcpFlag::Ack]);
                        assert_eq!(row.tcp_syn, [42]);
                        assert_eq!(row.tcp_ack, [1]);
                        assert_eq!(row.tcp_window_size, [1024]);
                        assert_eq!(row.tcp_data_offset, [5]);
                    }
                    name => panic!("unexpected fixture {name}"),
                }
                assert_eq!(
                    serde_json::from_value::<TrafficPacketTemplate>(serde_json::to_value(&row).unwrap()).unwrap(),
                    row
                );
            } else {
                let row = strict::<TrafficRawPacketTemplate>(&raw);
                match row.name.as_deref().unwrap() {
                    "audit-vlan" => {
                        assert_eq!(row.ip_header_offset, [18]);
                        assert_eq!(row.udp_header_offset, [38]);
                    }
                    "audit-ipv6" => {
                        assert_eq!(row.ipv6_header_offset, [14]);
                        assert_eq!(row.udp_header_offset, [54]);
                    }
                    "audit-tcp" => {
                        assert_eq!(row.tcp_header_offset, [34]);
                        assert_eq!(row.random_ranges[0].offset(), 34);
                    }
                    name => panic!("unexpected fixture {name}"),
                }
            }
        }
    }
    assert!(serde_json::from_value::<TrafficPacketTemplate>(json!({"tcp-ack":"4294967296"})).is_err());
    assert!(serde_json::from_value::<TrafficPacketTemplate>(json!({"ipv6-hop-limit":"256"})).is_err());
    let future: TcpFlag = "future-flag".parse().unwrap();
    assert_eq!(serde_json::to_value(future).unwrap(), json!("future-flag"));
}
