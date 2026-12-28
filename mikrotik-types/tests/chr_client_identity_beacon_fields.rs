// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native optional `DHCPv6` association IDs and unattached Wi-Fi beacon intervals.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::interface::WifiNetworkProfile;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    synthetic_fields: Vec<String>,
    row: Row,
}

fn captures() -> Vec<Capture> {
    serde_json::from_str(include_str!("fixtures/chr-client-identity-beacon-fields.json")).unwrap()
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_string())).unwrap();
    assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
    typed
}

#[test]
fn native_optional_association_and_beacon_values_preserve_cleared_state() {
    let mut witnessed = BTreeSet::new();
    for capture in captures() {
        assert!(capture.synthetic_fields.is_empty());
        let configured = match capture.command.as_str() {
            "/ipv6/dhcp-client/print" => {
                let row = strict::<Ipv6DhcpClient>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.request.as_deref(), Some("prefix"));
                assert!([Some("ether2"), Some("ether3")].contains(&row.interface.as_deref()));
                if let Some(identity) = row.custom_iapd_id {
                    assert_eq!(identity, 4091);
                    true
                } else {
                    false
                }
            }
            "/interface/wifi/network/print" => {
                let row = strict::<WifiNetworkProfile>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.managed, (capture.router_os_version == "7.24.5").then_some(false));
                if let Some(interval) = row.beacon_interval {
                    assert_eq!(interval.as_duration(), Duration::from_millis(120));
                    true
                } else {
                    false
                }
            }
            other => panic!("unexpected native endpoint {other}"),
        };
        witnessed.insert((capture.router_os_version, capture.command, configured));
    }
    for version in ["7.20.7", "7.22.2", "7.24.5"] {
        for configured in [false, true] {
            assert!(witnessed.contains(&(version.into(), "/ipv6/dhcp-client/print".into(), configured)));
        }
    }
    for version in ["7.22.2", "7.24.5"] {
        for configured in [false, true] {
            assert!(witnessed.contains(&(version.into(), "/interface/wifi/network/print".into(), configured)));
        }
    }
}

#[test]
fn association_ids_reject_overflow_and_beacon_intervals_reject_invalid_units() {
    let captures = captures();
    let mut client = captures
        .iter()
        .find(|capture| capture.row.contains_key("custom-iapd-id"))
        .unwrap()
        .row
        .clone();
    client.insert("custom-iapd-id".into(), "4294967296".into());
    assert!(deserialize_with_ignored::<Ipv6DhcpClient, _>(&client, |_| {}).is_err());
    let mut network = captures
        .iter()
        .find(|capture| capture.row.contains_key("beacon-interval"))
        .unwrap()
        .row
        .clone();
    network.insert("beacon-interval".into(), "120cars".into());
    assert!(deserialize_with_ignored::<WifiNetworkProfile, _>(&network, |_| {}).is_err());
}
