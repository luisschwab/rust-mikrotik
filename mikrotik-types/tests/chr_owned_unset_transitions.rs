// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native optional properties and inferred packet addresses stay strictly typed.

use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::Ipv6NeighborDiscovery;
use mikrotik_types::api::routing::RoutingFilterSelectRule;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use mikrotik_types::api::routing::RoutingRule;
use mikrotik_types::api::tool::TrafficGenerator;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use serde::de::DeserializeOwned;

#[path = "support/command_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
    value
}

#[test]
fn native_optional_and_inferred_rows_decode_without_losing_fields() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-unset-transitions.json")).unwrap();
    let mut menus = BTreeSet::new();
    let mut inferred_source = false;
    let mut inferred_destination = false;
    let mut explicit_metric = false;
    let mut selection_filter = false;
    for capture in captures {
        assert!(!capture.rows.is_empty());
        menus.insert(capture.command.clone());
        for row in capture.rows {
            match capture.command.as_str() {
                "/ip/dhcp-server/lease/print" => {
                    strict::<DhcpLease>(&row);
                }
                "/ipv6/nd/print" => {
                    strict::<Ipv6NeighborDiscovery>(&row);
                }
                "/tool/traffic-generator/print" => {
                    strict::<TrafficGenerator>(&row);
                }
                "/routing/rule/print" => {
                    strict::<RoutingRule>(&row);
                }
                "/routing/isis/interface-template/print" => {
                    let template = strict::<RoutingIsisInterfaceTemplate>(&row);
                    explicit_metric |= template.bcast_l1_metric == Some(42);
                }
                "/tool/traffic-generator/packet-template/print" => {
                    let template = strict::<TrafficPacketTemplate>(&row);
                    inferred_source |= !template.assumed_ip_src.is_empty();
                    inferred_destination |= !template.assumed_ip_dst.is_empty();
                }
                "/routing/filter/select-rule/print" => {
                    let rule = strict::<RoutingFilterSelectRule>(&row);
                    selection_filter |= rule.do_where.as_deref() == Some("auditCaptureOwnedFilter");
                }
                _ => panic!("unexpected captured endpoint"),
            }
        }
    }
    assert_eq!(menus.len(), 7);
    assert!(inferred_source && inferred_destination && explicit_metric && selection_filter);
}

#[test]
fn inferred_addresses_and_metric_overrides_reject_invalid_wire_values() {
    for field in ["assumed-ip-src", "assumed-ip-dst"] {
        let row = Row::from([(field.into(), "not-an-address".into())]);
        assert!(deserialize_with_ignored::<TrafficPacketTemplate, _>(&row, |_| {}).is_err());
    }
    let row = Row::from([("bcast.l1.metric".into(), "not-a-metric".into())]);
    assert!(deserialize_with_ignored::<RoutingIsisInterfaceTemplate, _>(&row, |_| {}).is_err());
}
