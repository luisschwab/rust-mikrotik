// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real legacy signaling profiles, including their explicit split-horizon sentinel.

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::interface::LegacyBgpVpls;
use mikrotik_types::api::interface::LegacyCiscoBgpVpls;
use mikrotik_types::api::interface::VplsControlWord;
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

#[test]
fn native_legacy_vpls_defaults_decode_without_losing_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-legacy-vpls-fields.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        match capture.command.as_str() {
            "/interface/vpls/bgp-vpls/print" => {
                let row: LegacyBgpVpls = strict(&capture.row);
                assert_eq!(row.bridge_horizon, Some(BridgeHorizon::None));
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.inactive, Some(true));
                assert_eq!(row.site_id, Some(1));
                assert_eq!(row.pw_mtu, Some(1500));
                assert_eq!(row.use_control_word, Some(VplsControlWord::Enabled));
                assert_eq!(row.route_distinguisher.unwrap().to_string(), "64514:230");
            }
            "/interface/vpls/cisco-bgp-vpls/print" => {
                let row: LegacyCiscoBgpVpls = strict(&capture.row);
                assert_eq!(row.bridge_horizon, Some(BridgeHorizon::None));
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.inactive, Some(true));
                assert_eq!(row.pw_mtu, Some(1500));
                assert_eq!(row.l2router_id.unwrap().to_string(), "192.0.2.150");
                assert_eq!(row.vpls_id.unwrap().to_string(), "64514:270");
            }
            other => panic!("unexpected native endpoint {other}"),
        }
    }
}

#[test]
fn split_horizon_preserves_sentinel_and_numeric_groups_and_rejects_invalid_text() {
    assert_eq!("none".parse::<BridgeHorizon>().unwrap(), BridgeHorizon::None);
    assert_eq!("4091".parse::<BridgeHorizon>().unwrap(), BridgeHorizon::Group(4091));
    assert_eq!(serde_json::to_string(&BridgeHorizon::Group(4091)).unwrap(), "\"4091\"");
    for wire in ["", "-1", "4294967296", "auto", "none,1"] {
        assert!(
            wire.parse::<BridgeHorizon>().is_err(),
            "unexpected accepted value {wire}"
        );
    }
    let row = Row::from([("bridge-horizon".into(), "auto".into())]);
    assert!(deserialize_with_ignored::<LegacyBgpVpls, _>(&row, |_| {}).is_err());
    assert!(deserialize_with_ignored::<LegacyCiscoBgpVpls, _>(&row, |_| {}).is_err());
}
