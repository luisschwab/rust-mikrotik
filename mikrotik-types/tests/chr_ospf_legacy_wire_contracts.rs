// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit empty fields and inactive routing rows captured from owned CHRs.

use mikrotik_types::Row;
use mikrotik_types::api::routing::RoutingOspfAreaRange;
use mikrotik_types::api::routing::RoutingOspfInterfaceTemplate;
use mikrotik_types::api::routing::RoutingOspfInterfaceV6;
use mikrotik_types::api::routing::RoutingOspfNbmaNeighborV6;
use mikrotik_types::api::routing::RoutingOspfNetworkV6;
use mikrotik_types::api::routing::RoutingOspfStaticNeighbor;
use mikrotik_types::api::routing::RoutingRipInterfaceV6;
use mikrotik_types::api::routing::RoutingRipNetworkV6;
use mikrotik_types::deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

fn checked<T: DeserializeOwned + Serialize>(row: &Row) -> T {
    let typed = deserialize::<T>(row).unwrap();
    let serialized = serde_json::to_value(&typed).unwrap();
    for field in row.keys() {
        if field == "authentication-key" {
            assert!(serialized.get(field).is_none());
        } else {
            let canonical = if field == "range" { "prefix" } else { field };
            assert!(serialized.get(canonical).is_some(), "unmodeled field {field}");
        }
    }
    typed
}

#[test]
fn captured_ospf_and_legacy_rip_fields_decode_without_loss() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-ospf-legacy-wire-contracts.json")).unwrap();
    for capture in captures {
        assert!(matches!(capture.version.as_str(), "6.49.22" | "7.24.5"));
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/ospf/interface-template/print" => {
                    let typed = checked::<RoutingOspfInterfaceTemplate>(&row);
                    assert_eq!(typed.passive, Some(true));
                }
                "/routing/ospf/interface/print" => {
                    let typed = checked::<RoutingOspfInterfaceV6>(&row);
                    assert_eq!(typed.passive, Some(true));
                }
                "/routing/ospf/area/range/print" => {
                    checked::<RoutingOspfAreaRange>(&row);
                }
                "/routing/ospf/static-neighbor/print" => {
                    checked::<RoutingOspfStaticNeighbor>(&row);
                }
                "/routing/ospf/network/print" => {
                    checked::<RoutingOspfNetworkV6>(&row);
                }
                "/routing/ospf/nbma-neighbor/print" => {
                    checked::<RoutingOspfNbmaNeighborV6>(&row);
                }
                "/routing/rip/network/print" => {
                    checked::<RoutingRipNetworkV6>(&row);
                }
                "/routing/rip/interface/print" => {
                    let typed = checked::<RoutingRipInterfaceV6>(&row);
                    assert_eq!(typed.key_chain.as_deref(), Some(""));
                    assert_eq!(typed.in_prefix_list.as_deref(), Some(""));
                    assert_eq!(typed.out_prefix_list.as_deref(), Some(""));
                }
                command => panic!("unexpected capture {command}"),
            }
        }
    }
}

#[test]
fn ospf_presence_flag_preserves_false_and_missing_values() {
    for (wire, expected) in [
        ("\"\"", Some(true)),
        ("\"true\"", Some(true)),
        ("false", Some(false)),
        ("null", None),
    ] {
        let row: RoutingOspfInterfaceTemplate = serde_json::from_str(&format!("{{\"passive\":{wire}}}")).unwrap();
        assert_eq!(row.passive, expected);
    }
    let missing: RoutingOspfInterfaceTemplate = serde_json::from_str("{}").unwrap();
    assert_eq!(missing.passive, None);
    assert!(serde_json::from_str::<RoutingOspfInterfaceTemplate>(r#"{"disabled":""}"#).is_err());
    assert!(serde_json::from_str::<RoutingOspfInterfaceTemplate>(r#"{"passive":"invalid"}"#).is_err());
}

#[test]
fn captured_authentication_fields_are_redacted_even_when_populated() {
    let row = Row::from([("authentication-key".into(), "fixture-secret-not-public".into())]);
    let ospf = checked::<RoutingOspfInterfaceV6>(&row);
    let rip = checked::<RoutingRipInterfaceV6>(&row);
    assert!(ospf.authentication_key.is_some());
    assert!(rip.authentication_key.is_some());
    assert!(!format!("{ospf:?} {rip:?}").contains("fixture-secret-not-public"));
}
