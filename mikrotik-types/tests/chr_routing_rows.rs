// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode newly configured v7 routing and shared `PPPoE` rows.

use mikrotik_types::Row;
use mikrotik_types::api::interface::InterfacePppoeServerServer;
use mikrotik_types::api::routing::RoutingOspfArea;
use mikrotik_types::api::routing::RoutingOspfInstance;
use mikrotik_types::api::routing::RoutingRule;
use mikrotik_types::api::service::MplsInterface;
use mikrotik_types::api::service::MplsLdp;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn pppoe_and_routing_rows_decode_version_specific_state() {
    let pppoe = deserialize::<InterfacePppoeServerServer>(&row(&[
        ("interface", "audit-vlan"),
        ("service-name", "audit-pppoe"),
        ("default-profile", "audit-ppp"),
        ("disabled", "true"),
        ("invalid", "false"),
    ]))
    .unwrap();
    assert_eq!(pppoe.service_name.as_deref(), Some("audit-pppoe"));
    assert!(deserialize::<InterfacePppoeServerServer>(&row(&[("invalid", "maybe")])).is_err());

    let rule = deserialize::<RoutingRule>(&row(&[
        ("action", "lookup-only-in-table"),
        ("comment", "audit-rule"),
        ("disabled", "true"),
        ("inactive", "false"),
        ("table", "audit-table"),
    ]))
    .unwrap();
    assert_eq!(rule.disabled, Some(true));
    assert!(deserialize::<RoutingRule>(&row(&[("disabled", "maybe")])).is_err());

    let instance = deserialize::<RoutingOspfInstance>(&row(&[
        ("name", "audit-ospf"),
        ("version", "2"),
        ("vrf", "main"),
        ("disabled", "true"),
        ("inactive", "true"),
    ]))
    .unwrap();
    assert_eq!(instance.version, Some(2));
    assert!(deserialize::<RoutingOspfInstance>(&row(&[("version", "256")])).is_err());

    let area = deserialize::<RoutingOspfArea>(&row(&[
        ("name", "audit-ospf-area"),
        ("instance", "audit-ospf"),
        ("inactive", "true"),
    ]))
    .unwrap();
    assert_eq!(area.inactive, Some(true));
}

#[test]
fn mpls_rows_decode_multiple_instance_fields() {
    let interface = deserialize::<MplsInterface>(&row(&[
        ("interface", "audit-vlan"),
        ("mpls-mtu", "1508"),
        ("comment", "audit-mpls"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(interface.comment.as_deref(), Some("audit-mpls"));

    let ldp = deserialize::<MplsLdp>(&row(&[
        (".id", "*1"),
        ("lsr-id", "192.0.2.1"),
        ("transport-addresses", "192.0.2.1"),
        ("comment", "audit-ldp"),
        ("disabled", "true"),
        ("inactive", "true"),
    ]))
    .unwrap();
    assert_eq!(ldp.transport_addresses.as_deref(), Some("192.0.2.1"));
    assert!(deserialize::<MplsLdp>(&row(&[("inactive", "maybe")])).is_err());
}
