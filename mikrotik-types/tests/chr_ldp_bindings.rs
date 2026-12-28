// SPDX-License-Identifier: MIT OR Apache-2.0

//! LDP bindings and routing metadata observed on two linked `RouterOS` 7.25.3 guests.

use mikrotik_types::Row;
use mikrotik_types::api::routing::RoutingRoute;
use mikrotik_types::api::service::MplsLdpNeighbor;
use mikrotik_types::api::service::MplsLocalMapping;
use mikrotik_types::api::service::MplsRemoteMapping;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::ip::IpHostOrPrefix;

#[test]
fn bindings_distinguish_host_routes_from_explicit_networks() {
    for (address, host) in [("192.0.2.2", true), ("0.0.0.0/0", false)] {
        let row: Row =
            serde_json::from_value(serde_json::json!({"dst-address": address, "peer": "192.0.2.2:0"})).unwrap();
        let remote = deserialize::<MplsRemoteMapping>(&row).unwrap();
        assert_eq!(remote.peer.unwrap().to_string(), "192.0.2.2:0");
        let local = deserialize::<MplsLocalMapping>(&row).unwrap();
        assert_eq!(local.dst_address, remote.dst_address);
        assert_eq!(matches!(local.dst_address.unwrap(), IpHostOrPrefix::Host(_)), host);
    }
    let invalid: Row = serde_json::from_str(r#"{"dst-address":"192.0.2.999"}"#).unwrap();
    assert!(deserialize::<MplsLocalMapping>(&invalid).is_err());
    assert!(deserialize::<MplsRemoteMapping>(&invalid).is_err());
}

#[test]
fn linked_neighbors_and_routes_retain_ldp_metadata() {
    let neighbor: Row = serde_json::from_str(r#"{"used-afi":"ip","peer":"192.0.2.2:0"}"#).unwrap();
    assert_eq!(deserialize::<MplsLdpNeighbor>(&neighbor).unwrap().used_afi, ["ip"]);
    let row: Row = serde_json::from_str(r#"{"ldp-mapping":"true","ldp.label":"3","ldp.peer-id":"1"}"#).unwrap();
    let route = deserialize::<RoutingRoute>(&row).unwrap();
    assert_eq!(route.ldp_mapping, Some(true));
    assert_eq!(route.ldp_label.unwrap().to_string(), "3");
    assert_eq!(route.ldp_peer_id, Some(1));
    let address: Row = serde_json::from_str(r#"{"ldp-address":"true"}"#).unwrap();
    assert_eq!(deserialize::<RoutingRoute>(&address).unwrap().ldp_address, Some(true));
}
