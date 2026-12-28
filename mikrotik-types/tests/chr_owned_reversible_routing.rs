// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native routing moves, source clearing, and cleanup retain concrete domain values.

use core::net::IpAddr;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::routing::RoutingFilterNumList;
use mikrotik_types::api::routing::RoutingGmp;
use mikrotik_types::api::routing::RoutingIsisInstance;
use mikrotik_types::api::routing::RoutingRule;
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
fn routing_sources_and_ordering_metadata_decode_without_dropping_fields() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-reversible-routing.json")).unwrap();
    let mut source = false;
    let mut moved = false;
    let mut restored = false;
    for capture in captures {
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/gmp/print" => {
                    let membership = strict::<RoutingGmp>(&row);
                    source |= membership.sources == vec!["192.0.2.42".parse::<IpAddr>().unwrap()];
                }
                "/routing/filter/num-list/print" => {
                    let list = strict::<RoutingFilterNumList>(&row);
                    moved |= list.next_id == Some("*1".parse().unwrap());
                    restored |= list.next_id == Some("*FFFFFFFF".parse().unwrap());
                }
                "/routing/isis/instance/print" => {
                    strict::<RoutingIsisInstance>(&row);
                }
                "/routing/rule/print" => {
                    strict::<RoutingRule>(&row);
                }
                _ => panic!("unexpected native routing endpoint"),
            }
        }
    }
    assert!(source && moved && restored);
}

#[test]
fn malformed_multicast_source_addresses_are_rejected() {
    for value in ["invalid", "192.0.2.42,invalid"] {
        let row = Row::from([("sources".into(), value.into())]);
        assert!(deserialize_with_ignored::<RoutingGmp, _>(&row, |_| {}).is_err());
    }
}
