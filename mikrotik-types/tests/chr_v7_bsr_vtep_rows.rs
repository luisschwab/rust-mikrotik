// SPDX-License-Identifier: MIT OR Apache-2.0

//! CHR rows for `RouterOS` v7 multicast, VXLAN, and scoped OSPF fixtures.

use mikrotik_types::api::interface::VxlanVtep;
use mikrotik_types::api::routing::PimsmBsrCandidate;
use mikrotik_types::api::routing::PimsmBsrRpCandidate;
use mikrotik_types::api::routing::RoutingOspfStaticNeighbor;
use mikrotik_types::api::service::MplsTrafficEngPath;
use serde_json::json;

#[test]
fn configured_multicast_and_vxlan_rows_decode() {
    let vtep: VxlanVtep = serde_json::from_value(json!({
        ".id": "*1", "interface": "audit-vxlan", "remote-ip": "192.0.2.91",
        "disabled": "true", "dynamic": "false", "comment": "audit-vtep"
    }))
    .unwrap();
    assert_eq!(vtep.remote_ip.unwrap().to_string(), "192.0.2.91");

    let bsr: PimsmBsrCandidate = serde_json::from_value(json!({
        ".id": "*2", "address": "192.0.2.92", "instance": "audit-pimsm",
        "priority": "1", "disabled": "true", "inactive": "true"
    }))
    .unwrap();
    assert_eq!(bsr.priority, Some(1));

    let rp: PimsmBsrRpCandidate = serde_json::from_value(json!({
        ".id": "*3", "address": "192.0.2.93", "group": "239.0.0.0/8",
        "instance": "audit-pimsm", "priority": "1", "disabled": "true", "inactive": "true"
    }))
    .unwrap();
    assert!(rp.group.is_some());

    let ospf: RoutingOspfStaticNeighbor = serde_json::from_value(json!({
        ".id": "*4", "address": "192.0.2.94%ether1", "area": "audit-ospf-area",
        "instance-id": "0", "poll-interval": "2m", "disabled": "true",
        "comment": "audit-ospf-static"
    }))
    .unwrap();
    assert_eq!(
        ospf.address.as_ref().and_then(|address| address.scope()),
        Some("ether1")
    );
    assert_eq!(ospf.instance_id, Some(0));

    let path: MplsTrafficEngPath = serde_json::from_value(json!({
        ".id": "*5", "name": "audit-te-path", "use-cspf": "true",
        "disabled": "true", "comment": "audit-te-path"
    }))
    .unwrap();
    assert_eq!(path.use_cspf, Some(true));
}

#[test]
fn invalid_multicast_and_scoped_values_are_rejected() {
    assert!(serde_json::from_value::<VxlanVtep>(json!({"remote-ip": "invalid"})).is_err());
    assert!(serde_json::from_value::<PimsmBsrCandidate>(json!({"priority": "invalid"})).is_err());
    assert!(serde_json::from_value::<PimsmBsrRpCandidate>(json!({"group": "invalid"})).is_err());
    assert!(serde_json::from_value::<RoutingOspfStaticNeighbor>(json!({"address": "192.0.2.94%"})).is_err());
    assert!(serde_json::from_value::<MplsTrafficEngPath>(json!({"use-cspf": "invalid"})).is_err());
}
