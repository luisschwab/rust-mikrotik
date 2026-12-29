// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native blackhole route flags and empty immediate gateways retain typed semantics.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::Route;
use mikrotik_types::api::routing::RoutingRoute;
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
fn native_blackhole_routes_decode_before_and_after_distance_reset() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-blackhole-route-reset-controls.json")).unwrap();
    let mut distances = Vec::new();
    let mut configuration_flags = 0;
    for capture in captures {
        for row in capture.rows {
            if capture.command == "/ip/route/print" {
                let value = strict::<Route>(&row);
                if row.contains_key("blackhole") {
                    assert_eq!(value.blackhole, Some(true));
                    assert!(value.immediate_gw.is_none());
                    configuration_flags += 1;
                }
            } else {
                let value = strict::<RoutingRoute>(&row);
                if row
                    .get("comment")
                    .is_some_and(|comment| comment == "audit-reset-route-0")
                {
                    assert_eq!(value.blackhole, Some(true));
                    assert!(value.immediate_gw.is_none());
                    distances.push(value.distance.unwrap());
                }
            }
        }
    }
    assert_eq!(configuration_flags, 4);
    assert_eq!(distances, [254, 1, 254, 1]);
}

#[test]
fn empty_route_gateways_preserve_strict_boolean_parsing() {
    let mut row = Row::from([
        ("immediate-gw".into(), String::new()),
        ("blackhole".into(), String::new()),
    ]);
    assert!(strict::<Route>(&row).immediate_gw.is_none());
    row.insert("disabled".into(), String::new());
    assert!(mikrotik_types::deserialize::<Route>(&row).is_err());
    row.remove("disabled");
    row.insert("blackhole".into(), "invalid".into());
    assert!(mikrotik_types::deserialize::<Route>(&row).is_err());
    row.remove("blackhole");
    row.insert("immediate-gw".into(), "192.0.2.1%ether2".into());
    assert!(strict::<Route>(&row).immediate_gw.is_some());
    row.insert("gateway".into(), String::new());
    assert!(strict::<Route>(&row).gateway.is_none());
    assert!(strict::<RoutingRoute>(&row).gateway.is_none());
    assert!("".parse::<mikrotik_types::primitives::routing::RouteGateway>().is_err());
}
