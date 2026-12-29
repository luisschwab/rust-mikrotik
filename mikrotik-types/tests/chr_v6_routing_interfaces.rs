// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed OSPF and MPLS LDP rows configured on disposable `RouterOS` 6 CHRs.

use mikrotik_types::api::ip::DhcpServerVendorClassId;
use mikrotik_types::api::routing::OspfRangeCost;
use mikrotik_types::api::routing::RoutingBgpInstanceVrfV6;
use mikrotik_types::api::routing::RoutingMmeInterfaceV6;
use mikrotik_types::api::routing::RoutingMmeNetworkV6;
use mikrotik_types::api::routing::RoutingOspfAreaRange;
use mikrotik_types::api::routing::RoutingOspfInterfaceV6;
use mikrotik_types::api::routing::RoutingOspfNbmaNeighborV6;
use mikrotik_types::api::routing::RoutingRipNeighborV6;
use mikrotik_types::api::service::MplsLdpAcceptFilter;
use mikrotik_types::api::service::MplsLdpAdvertiseFilter;
use mikrotik_types::api::service::MplsLdpInterface;
use serde_json::json;

#[test]
fn configured_legacy_ospf_and_mpls_rows_decode() {
    let ospf: RoutingOspfInterfaceV6 = serde_json::from_value(json!({
        ".id": "*1", "interface": "audit-bridge", "authentication": "none",
        "authentication-key-id": "1", "cost": "10", "dead-interval": "40s",
        "hello-interval": "10s", "instance-id": "0", "network-type": "broadcast",
        "priority": "1", "retransmit-interval": "5s", "transmit-delay": "1s",
        "passive": "true", "use-bfd": "false", "inactive": "true",
        "disabled": "true", "comment": "audit-ospf-if"
    }))
    .unwrap();
    assert_eq!(ospf.passive, Some(true));
    assert_eq!(ospf.cost, Some(10));

    let neighbor: RoutingOspfNbmaNeighborV6 = serde_json::from_value(json!({
        ".id": "*2", "address": "192.0.2.90", "instance": "default",
        "poll-interval": "2m", "priority": "1", "disabled": "true",
        "comment": "audit-nbma"
    }))
    .unwrap();
    assert_eq!(neighbor.address.unwrap().to_string(), "192.0.2.90");

    let interface: MplsLdpInterface = serde_json::from_value(json!({
        ".id": "*3", "interface": "audit-bridge", "accept-dynamic-neighbors": "true",
        "hello-interval": "5s", "hold-time": "15s", "transport-address": "0.0.0.0",
        "invalid": "false", "disabled": "true", "comment": "audit-ldp-interface"
    }))
    .unwrap();
    assert_eq!(interface.accept_dynamic_neighbors, Some(true));

    let accept: MplsLdpAcceptFilter = serde_json::from_value(json!({
        ".id": "*4", "prefix": "198.18.94.0/24", "neighbor": "all",
        "accept": "false", "disabled": "true", "comment": "audit-ldp-accept"
    }))
    .unwrap();
    assert_eq!(accept.accept, Some(false));
    assert_eq!(accept.prefix.unwrap().to_string(), "198.18.94.0/24");

    let advertise: MplsLdpAdvertiseFilter = serde_json::from_value(json!({
        ".id": "*5", "prefix": "198.18.95.0/24", "neighbor": "all",
        "advertise": "false", "disabled": "true", "comment": "audit-ldp-advertise"
    }))
    .unwrap();
    assert_eq!(advertise.advertise, Some(false));
    assert_eq!(advertise.prefix.unwrap().to_string(), "198.18.95.0/24");
}

#[test]
fn configured_legacy_routing_and_dhcp_rows_decode() {
    let rip: RoutingRipNeighborV6 = serde_json::from_value(json!({
        ".id": "*1", "address": "192.0.2.91", "disabled": "true",
        "comment": "audit-rip-neighbor"
    }))
    .unwrap();
    assert_eq!(rip.address.unwrap().to_string(), "192.0.2.91");

    let range: RoutingOspfAreaRange = serde_json::from_value(json!({
        ".id": "*2", "area": "backbone", "range": "198.18.96.0/24",
        "cost": "calculated", "advertise": "true", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(range.prefix.unwrap().as_str(), "198.18.96.0/24");
    assert_eq!(range.cost, Some(OspfRangeCost::Calculated));
    assert_eq!("10".parse::<OspfRangeCost>(), Ok(OspfRangeCost::Explicit(10)));
    assert!("invalid".parse::<OspfRangeCost>().is_err());

    let mme_interface: RoutingMmeInterfaceV6 = serde_json::from_value(json!({
        ".id": "*3", "interface": "audit-bridge", "passive": "false",
        "primary": "true", "messages-rx": "0", "messages-tx": "0",
        "disabled": "true", "comment": "audit-mme-interface"
    }))
    .unwrap();
    assert_eq!(mme_interface.messages_rx, Some(0));

    let mme_network: RoutingMmeNetworkV6 = serde_json::from_value(json!({
        ".id": "*4", "network": "198.18.97.0/24", "disabled": "true",
        "comment": "audit-mme-network"
    }))
    .unwrap();
    assert_eq!(mme_network.network.unwrap().as_str(), "198.18.97.0/24");

    let vendor: DhcpServerVendorClassId = serde_json::from_value(json!({
        ".id": "*5", "name": "audit-vendor-class", "vid": "audit-vendor",
        "address-pool": "none", "server": "all", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(vendor.vid.as_deref(), Some("audit-vendor"));

    let bgp_vrf: RoutingBgpInstanceVrfV6 = serde_json::from_value(json!({
        ".id": "*6", "instance": "default", "routing-mark": "audit-route-mark",
        "redistribute-connected": "false", "redistribute-ospf": "false",
        "redistribute-other-bgp": "false", "redistribute-rip": "false",
        "redistribute-static": "false", "invalid": "false", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(bgp_vrf.routing_mark.as_deref(), Some("audit-route-mark"));
    assert_eq!(bgp_vrf.redistribute_static, Some(false));
}
