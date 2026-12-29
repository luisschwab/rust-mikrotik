// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed v6 VPLS, IP packing, and OSPF sham-link fixture rows.

use mikrotik_types::api::interface::Dot1xAuthType;
use mikrotik_types::api::interface::Dot1xServer;
use mikrotik_types::api::interface::VplsControlWord;
use mikrotik_types::api::interface::VplsInterface;
use mikrotik_types::api::ip::IpPacking;
use mikrotik_types::api::ip::IpPackingMode;
use mikrotik_types::api::routing::RoutingOspfShamLinkV6;
use serde_json::json;

#[test]
fn configured_legacy_tunnel_and_packing_rows_decode() {
    let vpls: VplsInterface = serde_json::from_value(json!({
        ".id": "*1", "name": "audit-vpls", "remote-peer": "192.0.2.99",
        "vpls-id": "1:1", "advertised-l2mtu": "1500", "arp": "enabled",
        "arp-timeout": "auto", "cisco-style": "false", "cisco-style-id": "0",
        "disable-running-check": "false", "mac-address": "02:00:00:00:00:01",
        "mtu": "1500", "pw-type": "raw-ethernet", "running": "false",
        "use-control-word": "default", "disabled": "true", "comment": "audit-vpls"
    }))
    .unwrap();
    assert_eq!(vpls.remote_peer.unwrap().to_string(), "192.0.2.99");
    assert_eq!(vpls.running, Some(false));
    assert_eq!(vpls.use_control_word, Some(VplsControlWord::Default));

    let packing: IpPacking = serde_json::from_value(json!({
        ".id": "*2", "aggregated-size": "1500", "interface": "audit-bridge",
        "packing": "none", "unpacking": "none", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(packing.aggregated_size, Some(1500));
    assert_eq!(packing.packing, Some(IpPackingMode::None));

    let sham: RoutingOspfShamLinkV6 = serde_json::from_value(json!({
        ".id": "*3", "area": "backbone", "src-address": "192.0.2.1",
        "dst-address": "192.0.2.2", "cost": "10", "invalid": "false",
        "up": "false", "disabled": "true", "comment": "audit-sham-link"
    }))
    .unwrap();
    assert_eq!(sham.cost, Some(10));
    assert_eq!(sham.dst_address.unwrap().to_string(), "192.0.2.2");
}

#[test]
fn configured_dot1x_server_decodes_without_losing_optional_fields() {
    let server: Dot1xServer = serde_json::from_value(json!({
        ".id": "*4", "interface": "ether1", "accounting": "false",
        "auth-timeout": "30s", "auth-types": "dot1x",
        "interim-update": "0s", "retrans-timeout": "30s",
        "disabled": "true", "comment": "audit-dot1x-server"
    }))
    .unwrap();
    assert_eq!(server.interface.unwrap().as_str(), "ether1");
    assert_eq!(server.accounting, Some(false));
    assert_eq!(server.auth_types, vec![Dot1xAuthType::Dot1x]);
    assert!(server.interim_update.is_some());
    assert_eq!(server.disabled, Some(true));
}
