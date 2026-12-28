// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serial access captures containing inclusive IP ranges.

use mikrotik_types::Row;
use mikrotik_types::api::service::SerialRemoteAccess;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::IpAddressSelection;
use mikrotik_types::primitives::SerialRemotePeer;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    version: String,
    rows: Vec<Row>,
}
#[test]
fn serial_forwarding_range_captures_decode_on_v6_and_both_v7_dialects() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-serial-address-ranges.json")).unwrap();
    for capture in captures {
        for row in capture.rows {
            let value = deserialize::<SerialRemoteAccess>(&row).unwrap();
            let addresses = if capture.version == "7.24.5" {
                value
                    .remote_addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            } else {
                value
                    .allowed_addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            };
            assert_eq!(addresses.len(), 1);
            assert!(matches!(addresses[0].as_str(), "192.0.2.1-192.0.2.3" | "2001:db8::/64"));
        }
    }
}
#[test]
fn address_selections_validate_range_order_and_preserve_hosts_and_prefixes() {
    for valid in [
        "192.0.2.1",
        "192.0.2.1/32",
        "192.0.2.1-192.0.2.3",
        "2001:db8::1",
        "2001:db8::/64",
        "2001:db8::1-2001:db8::3",
    ] {
        let value: IpAddressSelection = valid.parse().unwrap();
        assert_eq!(value.to_string(), valid);
        assert_eq!(
            serde_json::from_str::<IpAddressSelection>(&serde_json::to_string(&value).unwrap()).unwrap(),
            value
        );
    }
    for invalid in [
        "192.0.2.3-192.0.2.1",
        "192.0.2.1-2001:db8::1",
        "192.0.2.1-192.0.2.2-192.0.2.3",
        "2001:db8::3-2001:db8::1",
        "192.0.2.1/33",
        "garbage",
    ] {
        assert!(invalid.parse::<IpAddressSelection>().is_err(), "{invalid}");
    }
}

#[test]
fn expanded_serial_peer_ports_round_trip_and_reject_socket_or_routing_table_syntax() {
    for valid in [
        "192.0.2.1@1234",
        "192.0.2.1-192.0.2.3@1234",
        "2001:db8::1@1234",
        "2001:db8::/64@1234",
    ] {
        let value: SerialRemotePeer = valid.parse().unwrap();
        assert_eq!(value.port(), Some(1234));
        assert_eq!(value.to_string(), valid);
        assert_eq!(
            serde_json::from_str::<SerialRemotePeer>(&serde_json::to_string(&value).unwrap()).unwrap(),
            value
        );
    }
    for invalid in [
        "192.0.2.1:1234",
        "[2001:db8::1]@1234",
        "192.0.2.1@main",
        "192.0.2.1@65536",
        "192.0.2.1@1@2",
        "192.0.2.1@",
    ] {
        assert!(invalid.parse::<SerialRemotePeer>().is_err(), "{invalid}");
    }
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-serial-peer-ports.json")).unwrap();
    for capture in captures {
        assert_eq!(capture.version, "7.24.5");
        for row in capture.rows {
            let value = deserialize::<SerialRemoteAccess>(&row).unwrap();
            assert_eq!(value.remote_addresses[0].port(), Some(1234));
        }
    }
}
