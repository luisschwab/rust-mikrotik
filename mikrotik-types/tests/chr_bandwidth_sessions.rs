// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured active TCP and UDP server sessions from both `RouterOS` families.

use core::net::IpAddr;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::BandwidthServerSession;
use mikrotik_types::api::tool::BandwidthTestDirection;
use mikrotik_types::api::tool::BandwidthTestProtocol;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    protocol: BandwidthTestProtocol,
    rows: Vec<Row>,
}

#[test]
fn active_session_captures_consume_all_fields_and_preserve_client_address_family() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-bandwidth-sessions.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        let mut carried_traffic = false;
        for raw in capture.rows {
            let mut ignored = Vec::new();
            let row: BandwidthServerSession =
                deserialize_with_ignored(&raw, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unmodeled session fields: {ignored:?}");
            assert!(row.id.is_some());
            assert_eq!(row.user.as_deref(), Some("audit-bandwidth"));
            assert_eq!(row.protocol, Some(capture.protocol));
            assert_eq!(row.direction, Some(BandwidthTestDirection::Both));
            assert_eq!(row.random_data, Some(false));
            assert_eq!(row.local_tx_speed, Some(100_000));
            assert_eq!(row.remote_tx_speed, Some(100_000));
            assert_eq!(row.tcp_connection_count, Some(1));
            let expected: IpAddr = if capture.router_os_version.starts_with('6') {
                "192.0.2.1".parse().unwrap()
            } else {
                "::ffff:192.0.2.1".parse().unwrap()
            };
            assert_eq!(row.client, Some(expected));
            assert_eq!(
                row.lost_packets.is_some(),
                capture.protocol == BandwidthTestProtocol::Udp
            );
            assert_eq!(row.tx_size.is_some(), capture.protocol == BandwidthTestProtocol::Udp);
            carried_traffic |=
                row.tx_total_average.is_some_and(|rate| rate > 0) && row.rx_total_average.is_some_and(|rate| rate > 0);
        }
        assert!(carried_traffic);
    }
}

#[test]
fn active_sessions_reject_invalid_protocol_addresses_and_counters() {
    for row in [
        json!({"client":"not-an-address"}),
        json!({"protocol":"sctp"}),
        json!({"direction":"sideways"}),
        json!({"local-tx-speed":"-1"}),
        json!({"lost-packets":"NaN"}),
        json!({"tx-size":"4294967296"}),
        json!({"tcp-connection-count":"65536"}),
    ] {
        assert!(serde_json::from_value::<BandwidthServerSession>(row).is_err());
    }
}
