// SPDX-License-Identifier: MIT OR Apache-2.0

//! Populated routing candidates and OSPF identities from a disposable CHR.

use core::net::IpAddr;

use mikrotik_types::Row;
use mikrotik_types::api::routing::PimsmBsrCandidate;
use mikrotik_types::api::routing::PimsmBsrRpCandidate;
use mikrotik_types::api::routing::RoutingOspfArea;
use mikrotik_types::api::routing::RoutingOspfInstance;
use mikrotik_types::api::routing::RoutingRipStaticNeighbor;
use mikrotik_types::deserialize;
use serde::Serialize;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

fn retained<T: serde::de::DeserializeOwned + Serialize>(row: &Row) -> T {
    let value = deserialize::<T>(row).unwrap();
    let serialized = serde_json::to_value(&value).unwrap();
    for field in row.keys() {
        assert!(serialized.get(field).is_some(), "unmodeled captured field {field}");
    }
    value
}

#[test]
fn captured_routing_rows_keep_addresses_ownership_and_disabled_state() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-routing-candidates.json")).unwrap();
    for capture in captures {
        assert_eq!(capture.version, "7.24.5");
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/rip/static-neighbor/print" => {
                    let value = retained::<RoutingRipStaticNeighbor>(&row);
                    assert_eq!(value.address, Some("192.0.2.200".parse::<IpAddr>().unwrap()));
                    assert_eq!(value.disabled, Some(true));
                }
                "/routing/pimsm/bsr/candidate/print" => {
                    let value = retained::<PimsmBsrCandidate>(&row);
                    assert_eq!(
                        value.address.as_ref().map(ToString::to_string),
                        Some("192.0.2.200".into())
                    );
                    assert_eq!(value.disabled, Some(true));
                    assert_eq!(value.inactive, Some(true));
                }
                "/routing/pimsm/bsr/rp-candidate/print" => {
                    let value = retained::<PimsmBsrRpCandidate>(&row);
                    assert_eq!(
                        value.address.as_ref().map(ToString::to_string),
                        Some("192.0.2.201".into())
                    );
                    assert_eq!(value.disabled, Some(true));
                    assert_eq!(value.inactive, Some(true));
                }
                "/routing/ospf/instance/print" => {
                    let value = retained::<RoutingOspfInstance>(&row);
                    assert_eq!(value.name.as_deref(), Some("audit-ospf-instance"));
                    assert_eq!(value.version, Some(2));
                    assert_eq!(value.disabled, Some(true));
                }
                "/routing/ospf/area/print" => {
                    let value = retained::<RoutingOspfArea>(&row);
                    assert_eq!(value.instance.as_deref(), Some("audit-ospf-instance"));
                    assert_eq!(value.disabled, Some(true));
                    assert_eq!(value.inactive, Some(true));
                }
                other => panic!("unexpected captured endpoint {other}"),
            }
        }
    }
}

#[test]
fn enabled_but_inactive_candidates_keep_scopes_and_endpoint_diagnostics() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-routing-inactive.json")).unwrap();
    for capture in captures {
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/rip/static-neighbor/print" => {
                    let value = retained::<RoutingRipStaticNeighbor>(&row);
                    assert_eq!(value.disabled, Some(false));
                    assert_eq!(value.about.as_deref(), Some("instance is not active"));
                }
                "/routing/pimsm/bsr/candidate/print" => {
                    let value = retained::<PimsmBsrCandidate>(&row);
                    assert_eq!(value.disabled, Some(false));
                    assert_eq!(value.address.as_ref().unwrap().scope(), Some("ether2"));
                    if row.contains_key("scope4") {
                        assert_eq!(value.scope4.unwrap().to_string(), "239.0.0.0/8");
                    } else {
                        assert_eq!(value.scope4, None);
                    }
                    assert_eq!(value.about.as_deref(), Some("instance is not active"));
                }
                "/routing/pimsm/bsr/rp-candidate/print" => {
                    let value = retained::<PimsmBsrRpCandidate>(&row);
                    assert_eq!(value.disabled, Some(false));
                    assert_eq!(value.address.as_ref().unwrap().scope(), Some("ether2"));
                    assert_eq!(value.about.as_deref(), Some("instance is not active"));
                }
                "/routing/ospf/area/print" => {
                    let value = retained::<RoutingOspfArea>(&row);
                    assert_eq!(value.disabled, Some(false));
                    assert_eq!(value.about.as_deref(), Some("instance is no active"));
                }
                other => panic!("unexpected captured endpoint {other}"),
            }
        }
    }
}

#[test]
fn legacy_optional_domain_tags_and_stub_costs_decode_without_ignoring_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-ospf-v6-optional.json")).unwrap();
    for capture in captures {
        assert_eq!(capture.version, "6.49.22");
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/ospf/instance/print" => {
                    let value = retained::<RoutingOspfInstance>(&row);
                    assert_eq!(value.domain_tag, Some(42));
                }
                "/routing/ospf/area/print" => {
                    let value = retained::<RoutingOspfArea>(&row);
                    assert_eq!(value.default_cost, Some(42));
                    assert_eq!(value.inject_summary_lsas, Some(true));
                }
                other => panic!("unexpected captured endpoint {other}"),
            }
        }
    }
}
