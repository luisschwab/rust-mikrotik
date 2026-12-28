// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native full-scenario rows distinguish unset runtime values from malformed data.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgeMdb;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpServerNetwork;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use mikrotik_types::api::routing::RoutingNexthop;
use mikrotik_types::deserialize;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[path = "support/command_row.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
    value
}

#[test]
fn captured_unset_runtime_fields_decode_without_ignored_fields() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-full-profile-empty-runtime.json")).unwrap();
    assert_eq!(captures.len(), 3);
    for capture in captures {
        match capture.command.as_str() {
            "/interface/bridge/mdb/print" => {
                let row: BridgeMdb = strict(&capture.row);
                assert!(row.on_interface.is_none());
                assert_eq!(row.interface.unwrap().as_str(), "audit-eoip");
                assert_eq!(row.invalid, Some(true));
            }
            "/ipv6/dhcp-client/print" => {
                let row: Ipv6DhcpClient = strict(&capture.row);
                assert!(row.duid.is_none());
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.interface.as_deref(), Some("audit-bridge"));
            }
            "/routing/nexthop/print" => {
                let row: RoutingNexthop = strict(&capture.row);
                assert!(row.immediate_gw_blackhole.is_none());
                assert!(row.immediate_gw_flap_count.is_none());
                assert!(row.immediate_gw_weight.is_empty());
                assert_eq!(row.reachable, Some(false));
            }
            command => panic!("unexpected captured command {command}"),
        }
    }
}

#[test]
fn runtime_sentinels_do_not_accept_malformed_duids_or_gateway_fields() {
    for value in ["", "0x123", "0xzz"] {
        assert!(deserialize::<Ipv6DhcpClient>(&Row::from([("duid".into(), value.into())])).is_err());
    }
    assert!(deserialize::<Ipv6DhcpClient>(&Row::from([("custom-duid".into(), "0x".into())])).is_err());
    for (field, value) in [
        ("immediate-gw.blackhole", "invalid"),
        ("immediate-gw.flap-count", "-1"),
        ("immediate-gw.weight", "invalid"),
    ] {
        assert!(deserialize::<RoutingNexthop>(&Row::from([(field.into(), value.into())])).is_err());
    }
}

#[test]
fn native_dhcp_network_controller_addresses_are_typed_and_empty_lists_are_preserved() {
    #[derive(Deserialize)]
    struct NetworkCapture {
        router_os_version: String,
        row: Row,
    }
    let captures: Vec<NetworkCapture> =
        serde_json::from_str(include_str!("fixtures/chr-dhcp-network-caps-manager.json")).unwrap();
    assert_eq!(captures.len(), 5);
    for capture in captures {
        assert!(capture.router_os_version.starts_with('6') || capture.router_os_version.starts_with('7'));
        let row: DhcpServerNetwork = strict(&capture.row);
        if capture.row["caps-manager"].is_empty() {
            assert!(row.caps_manager.is_empty());
        } else {
            assert_eq!(
                row.caps_manager.iter().map(ToString::to_string).collect::<Vec<_>>(),
                ["198.51.100.4", "198.51.100.5"]
            );
        }
    }
    assert!(
        deserialize::<DhcpServerNetwork>(&Row::from([("caps-manager".into(), "198.51.100.4,invalid".into())])).is_err()
    );
}

#[test]
fn native_bound_clients_decode_received_controller_addresses_strictly() {
    #[derive(Deserialize)]
    struct ClientCapture {
        row: Row,
    }
    let captures: Vec<ClientCapture> =
        serde_json::from_str(include_str!("fixtures/chr-dhcp-client-caps-managers.json")).unwrap();
    assert_eq!(captures.len(), 3);
    for capture in captures {
        let row: DhcpClient = strict(&capture.row);
        assert_eq!(
            row.caps_managers.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["198.51.100.4", "198.51.100.5"]
        );
    }
    for wire in ["198.51.100.4,invalid", "not-an-address"] {
        assert!(deserialize::<DhcpClient>(&Row::from([("caps-managers".into(), wire.into())])).is_err());
    }
    let empty: DhcpClient = deserialize(&Row::from([("caps-managers".into(), String::new())])).unwrap();
    assert!(empty.caps_managers.is_empty());
}
