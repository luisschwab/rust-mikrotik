// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native traffic template and tunnel peer rows retain every field without starting traffic.

use core::net::IpAddr;
use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::WireGuardPeer;
use mikrotik_types::api::tool::TrafficGeneratorPort;
use mikrotik_types::api::tool::TrafficGeneratorStream;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;
use serde::de::DeserializeOwned;

#[path = "support/command_rows.rs"]
mod capture;
use capture::Capture;
fn strict<T: DeserializeOwned>(row: &Row) {
    let mut ignored = Vec::new();
    let _: T = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
}
#[test]
fn captured_template_rows_are_strictly_typed_on_v6_and_v7() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-template-row-families.json")).unwrap();
    let mut menus = BTreeSet::new();
    for capture in captures {
        assert!(!capture.rows.is_empty());
        menus.insert(capture.command.clone());
        for row in capture.rows {
            match capture.command.as_str() {
                "/tool/traffic-generator/port/print" => strict::<TrafficGeneratorPort>(&row),
                "/tool/traffic-generator/packet-template/print" => strict::<TrafficPacketTemplate>(&row),
                "/tool/traffic-generator/raw-packet-template/print" => strict::<TrafficRawPacketTemplate>(&row),
                "/tool/traffic-generator/stream/print" => strict::<TrafficGeneratorStream>(&row),
                "/interface/wireguard/peers/print" => strict::<WireGuardPeer>(&row),
                _ => panic!("unexpected fixture endpoint"),
            }
        }
    }
    assert_eq!(menus.len(), 5);
}

#[test]
fn empty_raw_udp_checksum_means_unconfigured_and_typed_booleans_remain_valid() {
    for (wire, expected) in [("", None), ("false", Some(false)), ("true", Some(true))] {
        let template: TrafficRawPacketTemplate =
            deserialize_with_ignored(&Row::from([("udp-compute-checksum".into(), wire.into())]), |field| {
                panic!("unexpected field {field}")
            })
            .unwrap();
        assert_eq!(template.udp_compute_checksum, expected);
    }
    let enabled: TrafficRawPacketTemplate =
        serde_json::from_value(serde_json::json!({ "udp-compute-checksum": true })).unwrap();
    assert_eq!(enabled.udp_compute_checksum, Some(true));
    assert!(
        serde_json::from_value::<TrafficRawPacketTemplate>(
            serde_json::json!({ "udp-compute-checksum": "unknown-state" })
        )
        .is_err()
    );
}

#[test]
fn wireguard_current_endpoint_preserves_absence_and_valid_ip_addresses() {
    for wire in ["", "192.0.2.2", "2001:db8::2"] {
        let peer: WireGuardPeer = deserialize_with_ignored(
            &Row::from([("current-endpoint-address".into(), wire.into())]),
            |field| panic!("unexpected field {field}"),
        )
        .unwrap();
        assert_eq!(
            peer.current_endpoint_address,
            if wire.is_empty() {
                None
            } else {
                Some(wire.parse::<IpAddr>().unwrap())
            }
        );
    }
    assert!(
        serde_json::from_value::<WireGuardPeer>(serde_json::json!({ "current-endpoint-address": "invalid-address" }))
            .is_err()
    );
}
