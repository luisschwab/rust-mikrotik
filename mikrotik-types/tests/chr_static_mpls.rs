// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured static MPLS rows, label sentinels, and actual API numeric endpoints.

use mikrotik_types::Row;
use mikrotik_types::api::service::MplsLdpNeighbor;
use mikrotik_types::api::service::MplsLocalMapping;
use mikrotik_types::api::service::MplsRemoteMapping;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::mpls_label::MplsLabel;
use mikrotik_types::primitives::mpls_label::MplsLdpIdentifier;
use mikrotik_types::primitives::mpls_label::RouterOsMplsLabelNumber;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

fn decoded<T: DeserializeOwned + Serialize>(row: &Row) -> T {
    let value = deserialize::<T>(row).unwrap();
    let encoded = serde_json::to_value(&value).unwrap();
    for field in row.keys() {
        assert!(
            encoded.get(field).is_some(),
            "captured field {field} has no typed representation"
        );
    }
    value
}

#[test]
fn static_neighbor_and_mapping_models_preserve_every_captured_field() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-static-mpls.json")).unwrap();
    for capture in captures {
        assert!(["7.24.5", "7.20.7", "6.49.22"].contains(&capture.version.as_str()));
        for row in capture.rows {
            let disabled = row.get("disabled").map(|value| value == "true");
            match capture.command.as_str() {
                "/mpls/ldp/neighbor/print" => {
                    let value = decoded::<MplsLdpNeighbor>(&row);
                    assert_eq!(value.transport.unwrap().to_string(), "192.0.2.200");
                    assert_eq!(value.send_targeted, Some(false));
                    assert_eq!(value.disabled, disabled);
                }
                "/mpls/ldp/local-mapping/print" | "/mpls/local-bindings/print" => {
                    let value = decoded::<MplsLocalMapping>(&row);
                    assert_eq!(
                        value.dst_address.as_ref().map(ToString::to_string),
                        row.get("dst-address").cloned()
                    );
                    assert_eq!(value.label.unwrap().to_string(), row["label"]);
                    assert_eq!(value.disabled, disabled);
                }
                "/mpls/ldp/remote-mapping/print" | "/mpls/remote-bindings/print" => {
                    let value = decoded::<MplsRemoteMapping>(&row);
                    assert_eq!(value.label.unwrap().to_string(), row["label"]);
                    assert_eq!(value.nexthop.unwrap().to_string(), "192.0.2.200");
                    assert_eq!(value.disabled, disabled);
                }
                other => panic!("unexpected captured endpoint {other}"),
            }
        }
    }
}

#[test]
fn labels_round_trip_with_the_actual_inclusive_api_limit() {
    for wire in [
        "0",
        "16",
        "1000",
        "1048575",
        "1048576",
        "alert",
        "expl-null",
        "expl-null6",
        "impl-null",
        "none",
    ] {
        let label: MplsLabel = wire.parse().unwrap();
        assert_eq!(label.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<MplsLabel>(&serde_json::to_string(&label).unwrap()).unwrap(),
            label
        );
    }
    assert_eq!(RouterOsMplsLabelNumber::try_from(1_048_576).unwrap().value(), 1_048_576);
    assert!(RouterOsMplsLabelNumber::try_from(1_048_577).is_err());
    for wire in ["1048577", "-1", "4294967296", "invalid-null", "1000x"] {
        assert!(wire.parse::<MplsLabel>().is_err(), "{wire}");
    }
    let present = deserialize::<MplsLocalMapping>(&Row::from([("label".into(), "none".into())])).unwrap();
    let absent = deserialize::<MplsLocalMapping>(&Row::new()).unwrap();
    assert_eq!(present.label, Some(MplsLabel::None));
    assert_eq!(absent.label, None);
}

#[test]
fn ldp_identifiers_keep_label_spaces_distinct_from_ports() {
    for wire in ["192.0.2.1:0", "192.0.2.1:65535"] {
        let id: MplsLdpIdentifier = wire.parse().unwrap();
        assert_eq!(id.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<MplsLdpIdentifier>(&serde_json::to_string(&id).unwrap()).unwrap(),
            id
        );
    }
    for wire in ["192.0.2.1", "192.0.2.1:65536", "192.0.2.1:-1", "192.0.2.1:0:1", "bad:0"] {
        assert!(wire.parse::<MplsLdpIdentifier>().is_err(), "{wire}");
    }
}
