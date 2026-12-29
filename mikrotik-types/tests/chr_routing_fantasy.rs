// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native synthetic routes exercise typed generation controls and v6 absence.

use core::net::IpAddr;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::routing::RoutingFantasy;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    rows: Vec<Row>,
    traps: Vec<Row>,
}

#[test]
fn native_generators_decode_and_expose_actual_count_and_enabled_transitions() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-routing-fantasy.json")).unwrap();
    for version in ["7.24.5", "7.20.7"] {
        let mut counts = Vec::new();
        let mut enabled = false;
        for capture in captures.iter().filter(|capture| capture.router_os_version == version) {
            assert!(capture.traps.is_empty());
            for raw in &capture.rows {
                let mut ignored = Vec::new();
                let row: RoutingFantasy =
                    deserialize_with_ignored(raw, |field| ignored.push(field.to_owned())).unwrap();
                assert!(ignored.is_empty(), "{ignored:?}");
                assert_eq!(row.dst_address, Some("198.19.30.0".parse::<IpAddr>().unwrap()));
                assert_eq!(row.prefix_length, Some(24));
                assert_eq!(
                    row.gateway.as_ref().map(ToString::to_string).as_deref(),
                    Some("192.0.2.254")
                );
                enabled |= row.disabled == Some(false) && row.invalid == Some(false);
                counts.push(row.count.unwrap());
            }
        }
        assert!(enabled);
        assert!(
            counts.windows(2).any(|pair| pair == [2, 1]),
            "reset must restore a changed count"
        );
    }
    let unsupported = captures.iter().filter(|capture| capture.router_os_version == "6.49.22");
    assert!(unsupported.clone().any(|capture| capture.command.ends_with("/add")));
    for capture in unsupported {
        assert!(capture.rows.is_empty());
        assert!(
            capture
                .traps
                .iter()
                .any(|trap| trap["message"].contains("no such command"))
        );
    }
}

#[test]
fn malformed_generator_addresses_and_counts_are_rejected() {
    for (field, value) in [("dst-address", "invalid"), ("count", "-1"), ("prefix-length", "256")] {
        let row = Row::from([(field.into(), value.into())]);
        assert!(deserialize_with_ignored::<RoutingFantasy, _>(&row, |_| {}).is_err());
    }
}
