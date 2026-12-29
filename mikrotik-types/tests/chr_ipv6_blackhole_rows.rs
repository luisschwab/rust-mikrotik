// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native active and disabled IPv6 blackholes use presence flags and absent gateways.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::Ipv6Route;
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
fn native_ipv6_blackholes_decode_in_configuration_and_rib_models() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-ipv6-blackhole-rows.json")).unwrap();
    let mut active = 0;
    let mut disabled = 0;
    for capture in captures {
        for row in capture.rows {
            if capture.command == "/ipv6/route/print" {
                let route = strict::<Ipv6Route>(&row);
                if row
                    .get("comment")
                    .is_some_and(|value| value.starts_with("auditCaptureIpv6Blackhole"))
                {
                    assert_eq!(route.blackhole, Some(true));
                    assert!(route.immediate_gw.is_none());
                    assert_eq!(route.distance, Some(254));
                    if route.disabled == Some(true) {
                        disabled += 1;
                    } else {
                        active += 1;
                    }
                }
            } else {
                let route = strict::<RoutingRoute>(&row);
                if row
                    .get("comment")
                    .is_some_and(|value| value.starts_with("auditCaptureIpv6Blackhole"))
                {
                    assert_eq!(route.blackhole, Some(true));
                    assert!(route.immediate_gw.is_none());
                }
            }
        }
    }
    assert_eq!((active, disabled), (2, 2));
}

#[test]
fn ipv6_presence_and_empty_gateway_rules_remain_field_specific() {
    let mut row = Row::from([
        ("blackhole".into(), String::new()),
        ("immediate-gw".into(), String::new()),
    ]);
    assert_eq!(strict::<Ipv6Route>(&row).blackhole, Some(true));
    row.insert("disabled".into(), String::new());
    assert!(mikrotik_types::deserialize::<Ipv6Route>(&row).is_err());
    row.remove("disabled");
    row.insert("gateway".into(), String::new());
    assert!(strict::<Ipv6Route>(&row).gateway.is_none());
    assert!("".parse::<mikrotik_types::primitives::routing::RouteGateway>().is_err());
}
