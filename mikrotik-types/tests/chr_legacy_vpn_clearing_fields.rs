// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native legacy VRF and both BGP VPLS route-target clearing transitions.

use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::interface::LegacyBgpVpls;
use mikrotik_types::api::interface::LegacyCiscoBgpVpls;
use mikrotik_types::api::ip::IpRouteVrfV6;
use mikrotik_types::primitives::BgpRouteDistinguisher;
use mikrotik_types::primitives::BridgeHorizon;
use serde::de::DeserializeOwned;

#[path = "support/command_row.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_string())).unwrap();
    assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
    typed
}

fn configured(targets: &[BgpRouteDistinguisher]) -> bool {
    if targets.is_empty() {
        false
    } else {
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].to_string(), "64514:4091");
        true
    }
}

#[test]
fn native_route_targets_preserve_owned_identity_and_decode_clear_readback() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-legacy-vpn-clearing-fields.json")).unwrap();
    let mut states = BTreeSet::new();
    for capture in captures {
        let present = match capture.command.as_str() {
            "/ip/route/vrf/print" => {
                let row: IpRouteVrfV6 = strict(&capture.row);
                assert!(row.id.is_some());
                assert_eq!(row.disabled, Some(true));
                assert!(row.route_distinguisher.unwrap().to_string().starts_with("64514:"));
                assert!(row.import_route_targets.is_empty());
                configured(&row.export_route_targets)
            }
            "/interface/vpls/bgp-vpls/print" => {
                let row: LegacyBgpVpls = strict(&capture.row);
                assert!(row.id.is_some());
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.inactive, Some(true));
                assert_eq!(row.pw_mtu, Some(1500));
                assert!(matches!(row.bridge_horizon, Some(BridgeHorizon::Group(4090 | 4091))));
                assert!(row.import_route_targets.is_empty());
                configured(&row.export_route_targets)
            }
            "/interface/vpls/cisco-bgp-vpls/print" => {
                let row: LegacyCiscoBgpVpls = strict(&capture.row);
                assert!(row.id.is_some());
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.inactive, Some(true));
                assert_eq!(row.pw_mtu, Some(1500));
                assert!(matches!(row.bridge_horizon, Some(BridgeHorizon::Group(4090 | 4091))));
                assert!(row.import_route_targets.is_empty());
                configured(&row.export_route_targets)
            }
            other => panic!("unexpected native endpoint {other}"),
        };
        states.insert((capture.command, present));
    }
    assert_eq!(
        states.len(),
        6,
        "all three native endpoints need nondefault and cleared states"
    );
}

#[test]
fn invalid_route_target_and_distinguisher_values_fail_in_all_legacy_models() {
    for field in ["route-distinguisher", "import-route-targets", "export-route-targets"] {
        let row = Row::from([(field.into(), "4294967296:1".into())]);
        assert!(deserialize_with_ignored::<IpRouteVrfV6, _>(&row, |_| {}).is_err());
        assert!(deserialize_with_ignored::<LegacyBgpVpls, _>(&row, |_| {}).is_err());
        assert!(deserialize_with_ignored::<LegacyCiscoBgpVpls, _>(&row, |_| {}).is_err());
    }
}
