// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for routing types.

use alloc::string::ToString;
use alloc::vec;

use super::BgpConnection;
use super::BgpPeer;
use super::BgpRemoteAddress;
use super::BgpSession;
use super::RoutingNexthop;
use super::RoutingRoute;
use super::RoutingStatsMemory;
use crate::Row;

#[test]
fn routing_route_deserializes_live_typed_fields() {
    let mut row = Row::new();
    row.insert(".id".into(), "*8000000D".into());
    row.insert("afi".into(), "ip4".into());
    row.insert("dst-address".into(), "0.0.0.0/0".into());
    row.insert("gateway".into(), "192.168.1.254".into());
    row.insert("immediate-gw".into(), "192.168.1.254%ether1".into());
    row.insert("routing-table".into(), "main".into());
    row.insert("vrf-interface".into(), "ether1".into());
    row.insert("nexthop-id".into(), "*20182720".into());
    row.insert("distance".into(), "1".into());
    row.insert("active".into(), "true".into());

    let route = crate::deserialize::<RoutingRoute>(&row).expect("routing route row should deserialize");

    assert_eq!(route.afi.as_deref(), Some("ip4"));
    assert_eq!(route.distance, Some(1));
    assert_eq!(route.active, Some(true));
    assert_eq!(
        route.nexthop_id.expect("nexthop id should be present").as_str(),
        "*20182720"
    );
}

#[test]
fn routing_route_deserializes_scoped_ipv6_prefixes() {
    let mut row = Row::new();
    row.insert(".id".into(), "*201040CC".into());
    row.insert("afi".into(), "ip6".into());
    row.insert("dst-address".into(), "fe80::%ether1/64".into());
    row.insert("gateway".into(), "ether1".into());

    let route = crate::deserialize::<RoutingRoute>(&row).expect("scoped IPv6 route should deserialize");

    assert_eq!(
        route.dst_address.as_ref().map(ToString::to_string).as_deref(),
        Some("fe80::%ether1/64")
    );
}

#[test]
fn routing_nexthop_deserializes_ecmp_path_fields() {
    let mut row = Row::new();
    row.insert(".id".into(), "*202C28A0".into());
    row.insert("address".into(), "192.168.255.51".into());
    row.insert("immediate-gw.interface-idx".into(), "1313632,1313562".into());
    row.insert("immediate-gw.weight".into(), "1,1".into());

    let nexthop = crate::deserialize::<RoutingNexthop>(&row).expect("ECMP nexthop should deserialize");

    assert_eq!(nexthop.immediate_gw_interface_idx, vec![1_313_632, 1_313_562]);
    assert_eq!(nexthop.immediate_gw_weight, vec![1, 1]);
}

#[test]
fn bgp_session_deserializes_string_established_flag() {
    let mut row = Row::new();
    row.insert(".id".into(), "*2800001".into());
    row.insert("name".into(), "right-0-1".into());
    row.insert("established".into(), "true".into());
    row.insert("remote.address".into(), "10.200.0.2".into());
    row.insert("remote.as".into(), "65001".into());

    let session = crate::deserialize::<BgpSession>(&row).expect("BGP session row should deserialize");

    assert_eq!(session.established, Some(true));
    assert_eq!(session.remote_as, Some(65001));
}

#[test]
fn bgp_connection_deserializes_remote_peer_fields() {
    let mut row = Row::new();
    row.insert(".id".into(), "*2".into());
    row.insert("name".into(), "upstream-a".into());
    row.insert("disabled".into(), "false".into());
    row.insert("remote.address".into(), "198.51.100.9/32".into());
    row.insert("remote.as".into(), "64501".into());

    let connection = crate::deserialize::<BgpConnection>(&row).expect("BGP connection row should deserialize");

    assert_eq!(connection.name.as_deref(), Some("upstream-a"));
    assert_eq!(connection.disabled, Some(false));
    assert_eq!(
        connection.remote_address.map(|address| address.to_string()).as_deref(),
        Some("198.51.100.9/32")
    );
    assert_eq!(connection.remote_as, Some(64501));
}

#[test]
fn bgp_remote_addresses_validate_bare_prefix_and_json_values() {
    let bare = "198.51.100.9".parse::<BgpRemoteAddress>().unwrap();
    assert_eq!(bare.as_str(), "198.51.100.9");
    assert_eq!(bare.address().to_string(), "198.51.100.9");

    let prefix: BgpRemoteAddress = serde_json::from_str(r#""2001:db8::1/128""#).unwrap();
    assert_eq!(prefix.as_str(), "2001:db8::1/128");
    assert_eq!(prefix.address().to_string(), "2001:db8::1");
    assert!("not-an-address".parse::<BgpRemoteAddress>().is_err());
    assert!(serde_json::from_str::<BgpRemoteAddress>(r#""not-an-address""#).is_err());
}

#[test]
fn bgp_peer_deserializes_v6_remote_peer_fields() {
    let mut row = Row::new();
    row.insert(".id".into(), "*7".into());
    row.insert("name".into(), "Rt_BORDERv1".into());
    row.insert("disabled".into(), "false".into());
    row.insert("established".into(), "true".into());
    row.insert("remote-address".into(), "10.100.0.157".into());
    row.insert("remote-as".into(), "65001".into());

    let peer = crate::deserialize::<BgpPeer>(&row).expect("RouterOS v6 BGP peer row should deserialize");

    assert_eq!(peer.name.as_deref(), Some("Rt_BORDERv1"));
    assert_eq!(peer.disabled, Some(false));
    assert_eq!(peer.established, Some(true));
    assert_eq!(
        peer.remote_address.map(|address| address.to_string()).as_deref(),
        Some("10.100.0.157")
    );
    assert_eq!(peer.remote_as, Some(65001));
}

#[test]
fn routing_stats_memory_deserializes_fractional_page_slack() {
    let mut row = Row::new();
    row.insert(".id".into(), "*2".into());
    row.insert("name".into(), "Dst+1".into());
    row.insert("objects".into(), "1".into());
    row.insert("page-cell-count".into(), "282".into());
    row.insert("page-slack".into(), "253.75".into());

    let memory = crate::deserialize::<RoutingStatsMemory>(&row).expect("routing stats memory should deserialize");

    assert_eq!(memory.objects, Some(1));
    assert_eq!(memory.page_slack, Some(253.75));
}

#[test]
fn routing_stats_step_deserializes_negative_order() {
    let mut row = Row::new();
    row.insert(".id".into(), "*11".into());
    row.insert("context".into(), "PUBLISH".into());
    row.insert("cur-time".into(), "0ms".into());
    row.insert("max-time".into(), "0ms".into());
    row.insert("name".into(), "route/static/dst/publish".into());
    row.insert("order".into(), "-100".into());
    row.insert("pid".into(), "main".into());
    row.insert("running".into(), "false".into());
    row.insert("runs".into(), "274".into());
    row.insert("state".into(), "on".into());

    let step = crate::deserialize::<super::RoutingStatsStep>(&row).expect("routing stats step should deserialize");

    assert_eq!(step.order, Some(-100));
    assert_eq!(step.runs, Some(274));
}
