// SPDX-License-Identifier: MIT OR Apache-2.0

//! Mesh and locally generated routing rows found on software-only CHR guests.

use mikrotik_types::Row;
use mikrotik_types::api::interface::MeshPort;
use mikrotik_types::api::routing::RoutingOspfInterfaceV6;
use mikrotik_types::api::routing::RoutingOspfLsa;
use mikrotik_types::api::routing::RoutingRipInterfaceV6;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn mesh_port_decodes_configuration_and_link_state() {
    let port = deserialize::<MeshPort>(&row(&[
        (".id", "*1"),
        ("mesh", "audit-mesh"),
        ("interface", "audit-mesh-member"),
        ("path-cost", "15"),
        ("hello-interval", "10s"),
        ("port-type", "auto"),
        ("disabled", "true"),
        ("dynamic", "false"),
    ]))
    .unwrap();
    assert_eq!(port.path_cost, Some(15));
    assert_eq!(port.disabled, Some(true));
    assert!(port.hello_interval.is_some());
    assert!(deserialize::<MeshPort>(&row(&[("path-cost", "NaN")])).is_err());
}

#[test]
fn v7_ospf_and_rip_operational_fields_are_retained() {
    let ospf = deserialize::<RoutingOspfInterfaceV6>(&row(&[
        (".id", "*2"),
        ("address", "192.0.2.1"),
        ("area", "audit-ospf-live-area"),
        ("dynamic", "true"),
        ("state", "point-to-point"),
        ("type", "broadcast"),
        ("cost", "10"),
    ]))
    .unwrap();
    assert_eq!(ospf.area.as_deref(), Some("audit-ospf-live-area"));
    assert_eq!(ospf.dynamic, Some(true));
    assert_eq!(ospf.interface_type.as_deref(), Some("broadcast"));
    assert!(deserialize::<RoutingOspfInterfaceV6>(&row(&[("dynamic", "maybe")])).is_err());

    let rip = deserialize::<RoutingRipInterfaceV6>(&row(&[
        (".id", "*3"),
        ("interface", "ether2"),
        ("address", "192.0.2.1"),
        ("instance", "audit-rip-live"),
    ]))
    .unwrap();
    assert_eq!(rip.instance.as_deref(), Some("audit-rip-live"));
}

#[test]
fn local_ospf_lsa_decodes_identifier_and_origin() {
    let lsa = deserialize::<RoutingOspfLsa>(&row(&[
        (".id", "*1"),
        ("id", "1.1.1.1"),
        ("instance", "audit-ospf-live"),
        ("area", "audit-ospf-live-area"),
        ("originator", "1.1.1.1"),
        ("type", "router"),
        ("sequence", "0x80000001"),
        ("self-originated", "true"),
    ]))
    .unwrap();
    assert_eq!(lsa.row_id.unwrap().to_string(), "*1");
    assert_eq!(lsa.id.as_deref(), Some("1.1.1.1"));
    assert_eq!(lsa.self_originated, Some(true));
    assert!(deserialize::<RoutingOspfLsa>(&row(&[("self-originated", "maybe")])).is_err());
}
