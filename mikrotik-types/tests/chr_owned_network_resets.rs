// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native network row resets preserve supported defaults and release-specific behavior.

use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::api::interface::BridgePortMstOverride;
use mikrotik_types::api::interface::InterfaceOvpnServerServer;
use mikrotik_types::api::ip::ReverseProxy;
use mikrotik_types::api::routing::RoutingGmp;
use mikrotik_types::api::routing::RoutingRule;
use serde::de::DeserializeOwned;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

fn captures() -> Vec<Capture> {
    serde_json::from_str(include_str!("fixtures/chr-owned-network-reset-rows.json")).unwrap()
}

fn strict<T: DeserializeOwned>(row: &Row) {
    let mut ignored = Vec::new();
    let _: T = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
}

#[test]
fn captured_network_rows_and_private_parents_have_no_unmodeled_fields() {
    let mut menus = BTreeSet::new();
    let mut versions = BTreeSet::new();
    for capture in captures() {
        assert!(!capture.rows.is_empty());
        menus.insert(capture.command.clone());
        versions.insert(capture.router_os_version);
        for row in capture.rows {
            match capture.command.as_str() {
                "/interface/bridge/print" => strict::<Bridge>(&row),
                "/interface/bridge/port/print" => strict::<BridgePort>(&row),
                "/interface/bridge/port/mst-override/print" => strict::<BridgePortMstOverride>(&row),
                "/interface/ovpn-server/server/print" => strict::<InterfaceOvpnServerServer>(&row),
                "/routing/gmp/print" => strict::<RoutingGmp>(&row),
                "/ip/reverse-proxy/print" => strict::<ReverseProxy>(&row),
                "/routing/rule/print" => strict::<RoutingRule>(&row),
                _ => panic!("unexpected native fixture endpoint"),
            }
        }
    }
    assert_eq!(menus.len(), 7);
    assert_eq!(versions.len(), 3);
}

#[test]
fn native_resets_restore_changed_fields_on_current_release() {
    let captures = captures();
    for (menu, field) in [
        ("/interface/bridge/port/mst-override", "internal-path-cost"),
        ("/interface/ovpn-server/server", "max-mtu"),
        ("/routing/gmp", "groups"),
        ("/ip/reverse-proxy", "port"),
        ("/routing/rule", "src-address"),
    ] {
        let path = format!("{menu}/print");
        let rows: Vec<_> = captures
            .iter()
            .filter(|capture| capture.router_os_version == "7.24.5" && capture.command == path)
            .map(|capture| &capture.rows[0])
            .take(4)
            .collect();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].get(".id"), rows[3].get(".id"));
        assert_ne!(rows[1].get(field), rows[2].get(field), "{menu}");
        assert_eq!(rows[1].get(field), rows[3].get(field), "{menu}");
        assert_eq!(rows[1].get("disabled"), rows[3].get("disabled"));
    }
}

#[test]
fn v6_mst_reset_preserves_path_cost_instead_of_claiming_a_default_transition() {
    let captures = captures();
    let rows: Vec<_> = captures
        .iter()
        .filter(|capture| {
            capture.router_os_version == "6.49.22" && capture.command == "/interface/bridge/port/mst-override/print"
        })
        .map(|capture| &capture.rows[0])
        .take(4)
        .collect();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[1].get("internal-path-cost").map(String::as_str), Some("10"));
    assert_eq!(rows[2].get("internal-path-cost").map(String::as_str), Some("33333"));
    assert_eq!(rows[2], rows[3]);
}
