// SPDX-License-Identifier: MIT OR Apache-2.0

//! Software-only CHR traffic-generator template response rows.

use mikrotik_types::api::tool::TrafficGeneratorPort;
use mikrotik_types::api::tool::TrafficGeneratorStream;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;
use mikrotik_types::api::tool::TrafficTemplateAddress;
use mikrotik_types::api::tool::TrafficTemplateData;
use serde_json::json;

#[test]
fn raw_packet_template_decodes_observed_fields() {
    let row: TrafficRawPacketTemplate = serde_json::from_value(json!({
        ".id": "*1", "name": "audit-raw-packet",
        "header": "00112233445566778899aabb0800", "header-length": "14",
        "data": "incrementing", "data-byte": "0", "dynamic": "false",
        "compute-checksum-from-offset": "no-checksum", "special-footer": "none",
        "comment": "audit-raw-packet", "ip-header-offset": "0", "port": "audit-tg-port"
    }))
    .unwrap();
    assert_eq!(row.header_length, Some(14));
    assert_eq!(row.data, Some(TrafficTemplateData::Incrementing));
    assert_eq!(row.dynamic, Some(false));
}

#[test]
fn raw_packet_template_rejects_invalid_scalars() {
    assert!(serde_json::from_value::<TrafficRawPacketTemplate>(json!({"header-length": "invalid"})).is_err());
    assert!(serde_json::from_value::<TrafficRawPacketTemplate>(json!({"data": "010203"})).is_err());
}

#[test]
fn configured_port_packet_and_stream_rows_decode() {
    let port: TrafficGeneratorPort = serde_json::from_value(json!({
        ".id": "*1", "name": "audit-tg-port", "interface": "ether1",
        "first-header": "ip", "dynamic": "false", "invalid": "false", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(port.disabled, Some(true));

    let packet: TrafficPacketTemplate = serde_json::from_value(json!({
        ".id": "*2", "name": "audit-tg-packet", "header-stack": "ip",
        "ip-src": "192.0.2.1/32", "ip-dst": "192.0.2.2/32",
        "port": "audit-tg-port", "data": "incrementing",
        "assumed-ip-dscp": "0", "assumed-ip-frag-off": "0",
        "assumed-ip-id": "0", "assumed-ip-protocol": "udp",
        "assumed-ip-ttl": "64", "comment": "audit-tg-packet"
    }))
    .unwrap();
    assert_eq!(packet.assumed_ip_ttl, [64]);
    assert_eq!(packet.data, Some(TrafficTemplateData::Incrementing));
    assert_eq!(
        packet.ip_src.first().map(TrafficTemplateAddress::as_str),
        Some("192.0.2.1/32")
    );

    let canonical: TrafficPacketTemplate = serde_json::from_value(json!({
        "ip-src": "192.0.2.1", "ip-dst": "192.0.2.2"
    }))
    .unwrap();
    assert_eq!(
        canonical.ip_dst.first().map(TrafficTemplateAddress::as_str),
        Some("192.0.2.2")
    );

    let stream: TrafficGeneratorStream = serde_json::from_value(json!({
        ".id": "*3", "name": "audit-tg-stream", "id": "1",
        "port": "audit-tg-port", "tx-template": "audit-tg-packet",
        "cpu-core": "auto", "mbps": "0", "pps": "1",
        "packet-count": "0", "packet-size": "64", "disabled": "true", "invalid": "false"
    }))
    .unwrap();
    assert_eq!(stream.pps, Some(1));
    assert_eq!(stream.packet_size.as_deref(), Some("64"));
}

#[test]
fn configured_traffic_rows_reject_invalid_scalars() {
    assert!(serde_json::from_value::<TrafficGeneratorPort>(json!({"dynamic": "invalid"})).is_err());
    assert!(serde_json::from_value::<TrafficPacketTemplate>(json!({"ip-src": "invalid"})).is_err());
    assert!(serde_json::from_value::<TrafficGeneratorStream>(json!({"pps": "invalid"})).is_err());
}

#[test]
fn repeated_ip_headers_decode_lists_and_round_trip_typed_snapshots() {
    let row: TrafficPacketTemplate = serde_json::from_value(json!({
        "header-stack": "mac,ip,ip,udp",
        "ip-src": "192.0.2.1,198.18.0.1/32",
        "ip-dst": "192.0.2.2,198.18.0.2/32",
        "assumed-ip-dscp": "0,0",
        "assumed-ip-frag-off": "0,0",
        "assumed-ip-id": "0,1",
        "assumed-ip-protocol": "ip-encap,udp",
        "assumed-ip-ttl": "64,63"
    }))
    .unwrap();
    assert_eq!(row.ip_src.len(), 2);
    assert_eq!(row.ip_dst.len(), 2);
    assert_eq!(row.assumed_ip_ttl, [64, 63]);
    assert_eq!(row.assumed_ip_id, [0, 1]);
    assert_eq!(
        serde_json::from_value::<TrafficPacketTemplate>(serde_json::to_value(&row).unwrap()).unwrap(),
        row
    );
    assert!(serde_json::from_value::<TrafficPacketTemplate>(json!({"ip-src":"192.0.2.1,invalid"})).is_err());
}
