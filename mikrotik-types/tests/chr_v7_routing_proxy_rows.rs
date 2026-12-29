// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed rows for additional `RouterOS` 7 CHR routing and proxy fixtures.

use mikrotik_types::api::ip::ReverseProxy;
use mikrotik_types::api::routing::RoutingFilterSelectRule;
use mikrotik_types::api::routing::RoutingPimsmStaticRp;
use mikrotik_types::api::routing::RoutingRipStaticNeighbor;
use mikrotik_types::api::routing::RoutingRpki;
use serde_json::json;

#[test]
fn configured_routing_and_proxy_rows_decode() {
    let rip: RoutingRipStaticNeighbor = serde_json::from_value(json!({
        ".id": "*1", "address": "192.0.2.81", "instance": "audit-rip", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(rip.address.unwrap().to_string(), "192.0.2.81");

    let rp: RoutingPimsmStaticRp = serde_json::from_value(json!({
        ".id": "*2", "address": "192.0.2.82", "group": "239.0.0.0/8",
        "instance": "audit-pimsm", "inactive": "true", "disabled": "true",
        "comment": "audit-pimsm-rp"
    }))
    .unwrap();
    assert!(rp.group.is_some());
    assert_eq!(rp.inactive, Some(true));

    let rpki: RoutingRpki = serde_json::from_value(json!({
        ".id": "*3", "address": "192.0.2.83", "port": "323",
        "group": "audit-rpki", "disabled": "true", "comment": "audit-rpki"
    }))
    .unwrap();
    assert_eq!(rpki.port, Some(323));

    let proxy: ReverseProxy = serde_json::from_value(json!({
        ".id": "*4", "ip-address": "192.0.2.84", "port": "443",
        "sni": "example.invalid", "certificate": "none", "dynamic": "false",
        "disabled": "true", "comment": "audit-reverse-proxy"
    }))
    .unwrap();
    assert_eq!(proxy.port, Some(443));
    assert_eq!(proxy.dynamic, Some(false));

    let select: RoutingFilterSelectRule = serde_json::from_value(json!({
        ".id": "*5", "chain": "audit-select", "do-take": "1",
        "disabled": "true", "comment": "audit-select-rule"
    }))
    .unwrap();
    assert_eq!(select.do_take, Some(1));
}

#[test]
fn invalid_typed_addresses_and_ports_are_rejected() {
    assert!(serde_json::from_value::<RoutingRipStaticNeighbor>(json!({"address": "invalid"})).is_err());
    assert!(serde_json::from_value::<RoutingPimsmStaticRp>(json!({"group": "invalid"})).is_err());
    assert!(serde_json::from_value::<RoutingRpki>(json!({"port": "invalid"})).is_err());
    assert!(serde_json::from_value::<ReverseProxy>(json!({"ip-address": "invalid"})).is_err());
    assert!(serde_json::from_value::<RoutingFilterSelectRule>(json!({"do-take": "yes"})).is_err());
}
