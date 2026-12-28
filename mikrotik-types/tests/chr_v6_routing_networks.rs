// SPDX-License-Identifier: MIT OR Apache-2.0

//! `RouterOS` 6 routing network rows populated on disposable CHR guests.

use mikrotik_types::api::routing::RoutingBgpAggregateV6;
use mikrotik_types::api::routing::RoutingBgpNetworkV6;
use mikrotik_types::api::routing::RoutingOspfNetworkV6;
use mikrotik_types::api::routing::RoutingRipInterfaceV6;
use mikrotik_types::api::routing::RoutingRipNetworkV6;
use serde_json::json;

/// Decode prefix and state fields from each configured `RouterOS` 6 routing menu.
#[test]
fn configured_legacy_routing_networks_decode() {
    let ospf: RoutingOspfNetworkV6 = serde_json::from_value(json!({
        ".id": "*1", "area": "backbone", "network": "198.18.90.0/24",
        "disabled": "true", "comment": "audit-ospf-network"
    }))
    .unwrap();
    assert_eq!(ospf.network.unwrap().as_str(), "198.18.90.0/24");

    let rip: RoutingRipNetworkV6 = serde_json::from_value(json!({
        ".id": "*2", "network": "198.18.91.0/24", "disabled": "true",
        "comment": "audit-rip-network"
    }))
    .unwrap();
    assert_eq!(rip.network.unwrap().as_str(), "198.18.91.0/24");

    let bgp: RoutingBgpNetworkV6 = serde_json::from_value(json!({
        ".id": "*3", "network": "198.18.92.0/24", "synchronize": "false",
        "disabled": "true", "comment": "audit-bgp-network"
    }))
    .unwrap();
    assert_eq!(bgp.network.unwrap().as_str(), "198.18.92.0/24");
    assert_eq!(bgp.synchronize, Some(false));

    let aggregate: RoutingBgpAggregateV6 = serde_json::from_value(json!({
        ".id": "*4", "prefix": "198.18.93.0/24", "instance": "default",
        "active": "false", "disabled": "true", "comment": "audit-bgp-aggregate"
    }))
    .unwrap();
    assert_eq!(aggregate.prefix.unwrap().as_str(), "198.18.93.0/24");
    assert_eq!(aggregate.active, Some(false));

    let interface: RoutingRipInterfaceV6 = serde_json::from_value(json!({
        ".id": "*5", "interface": "audit-bridge", "passive": "true",
        "disabled": "true", "comment": "audit-rip-interface"
    }))
    .unwrap();
    assert_eq!(interface.passive, Some(true));
}
