// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native optional BGP, BFD and IS-IS fields from owned disabled configurations.

use core::net::Ipv4Addr;
use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::routing::BgpConnection;
use mikrotik_types::api::routing::BgpInstance;
use mikrotik_types::api::routing::BgpTemplate;
use mikrotik_types::api::routing::RoutingBfdConfiguration;
use mikrotik_types::api::routing::RoutingIsisInstance;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    row: Row,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_string())).unwrap();
    assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
    typed
}

#[test]
fn native_optional_routing_fields_decode_with_units_and_preserve_absence() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-routing-optional-fields.json")).unwrap();
    let mut witnessed = BTreeSet::new();
    for capture in captures {
        let configured = match capture.command.as_str() {
            "/routing/bgp/instance/print" => {
                let row = strict::<BgpInstance>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.asn, Some(64514));
                if let Some(cluster) = row.cluster_id {
                    assert_eq!(cluster, Ipv4Addr::new(192, 0, 2, 220));
                    true
                } else {
                    false
                }
            }
            "/routing/bgp/connection/print" => {
                let row = strict::<BgpConnection>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                if let Some(duration) = row.hold_time {
                    assert_eq!(duration.as_duration(), Duration::from_secs(120));
                    true
                } else {
                    false
                }
            }
            "/routing/bfd/configuration/print" => {
                let row = strict::<RoutingBfdConfiguration>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                if let Some(duration) = row.min_rx {
                    assert_eq!(duration.as_duration(), Duration::from_millis(300));
                    true
                } else {
                    false
                }
            }
            "/routing/bgp/template/print" => {
                let row = strict::<BgpTemplate>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                if let Some(duration) = row.hold_time {
                    assert_eq!(duration.as_duration(), Duration::from_secs(120));
                    true
                } else {
                    false
                }
            }
            "/routing/isis/instance/print" => {
                let row = strict::<RoutingIsisInstance>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                if let Some(size) = row.l1_lsp_max_size {
                    assert_eq!(size, 1400);
                    true
                } else {
                    false
                }
            }
            other => panic!("unexpected native endpoint {other}"),
        };
        witnessed.insert((capture.router_os_version, capture.command, configured));
    }
    for version in ["7.20.7", "7.24.5"] {
        for command in [
            "/routing/bfd/configuration/print",
            "/routing/bgp/template/print",
            "/routing/bgp/connection/print",
            "/routing/isis/instance/print",
        ] {
            for configured in [false, true] {
                assert!(witnessed.contains(&(version.into(), command.into(), configured)));
            }
        }
    }
    for configured in [false, true] {
        assert!(witnessed.contains(&("6.49.20".into(), "/routing/bgp/instance/print".into(), configured)));
    }
}

#[test]
fn legacy_bgp_cluster_ids_reject_ipv6_wire_values() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-routing-optional-fields.json")).unwrap();
    let mut row = captures
        .into_iter()
        .find(|capture| capture.row.contains_key("cluster-id"))
        .unwrap()
        .row;
    row.insert("cluster-id".into(), "2001:db8::1".into());
    assert!(deserialize_with_ignored::<BgpInstance, _>(&row, |_| {}).is_err());
}
