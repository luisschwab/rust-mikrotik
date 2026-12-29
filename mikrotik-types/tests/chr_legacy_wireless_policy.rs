// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict native software policy decoding and domain regressions without radios.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::WirelessAccessList;
use mikrotik_types::api::interface::WirelessChannel;
use mikrotik_types::api::interface::WirelessConnectList;
use mikrotik_types::primitives::WirelessInterfaceSelector;
use mikrotik_types::primitives::WirelessMhz;
use mikrotik_types::primitives::WirelessSignalGrace;
use mikrotik_types::primitives::WirelessSignalRange;
use mikrotik_types::primitives::WirelessTimeWindow;
use mikrotik_types::primitives::WirelessWeekday;
use serde::de::DeserializeOwned;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value =
        deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).expect("native row should decode");
    assert!(ignored.is_empty(), "unmodeled native fields: {ignored:?}");
    value
}

#[test]
fn native_wireless_rows_decode_every_field_and_keep_keys_private() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-legacy-wireless-policy.json"))
        .expect("native captures should parse");
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert_eq!(capture.router_os_version, "6.49.20");
        assert!(!capture.rows.is_empty());
        let row = &capture.rows[0];
        match capture.command.as_str() {
            "/interface/wireless/access-list/print" => {
                let mut row = row.clone();
                for field in ["private-key", "private-pre-shared-key", "management-protection-key"] {
                    row.insert(field.into(), "owned-fixture-secret".into());
                }
                let value: WirelessAccessList = strict(&row);
                assert_eq!(value.interface, Some(WirelessInterfaceSelector::Any));
                assert_eq!(value.signal_range.expect("signal range").minimum_dbm(), -120);
                let public = serde_json::to_value(&value).expect("public serialization");
                for field in ["private-key", "private-pre-shared-key", "management-protection-key"] {
                    assert!(public.get(field).is_none());
                }
                assert!(!format!("{value:?}").contains("owned-fixture-secret"));
                row.insert("signal-range".into(), "-30..-90".into());
                assert!(mikrotik_types::deserialize::<WirelessAccessList>(&row).is_err());
            }
            "/interface/wireless/connect-list/print" => {
                let value: WirelessConnectList = strict(row);
                assert_eq!(value.interface, Some(WirelessInterfaceSelector::Unassigned));
                assert_eq!(value.connect, Some(true));
                assert_eq!(value.three_gpp.as_deref(), Some(""));
                let mut invalid = row.clone();
                invalid.insert("iw-hessid".into(), "invalid".into());
                assert!(mikrotik_types::deserialize::<WirelessConnectList>(&invalid).is_err());
            }
            "/interface/wireless/channels/print" => {
                for native in &capture.rows {
                    let _: WirelessChannel = strict(native);
                }
                let value: WirelessChannel = strict(row);
                assert_eq!(value.frequency.expect("frequency").as_kilohertz(), 2_412_000);
                let mut fractional = row.clone();
                fractional.insert("frequency".into(), "2412.5".into());
                let value: WirelessChannel = strict(&fractional);
                assert_eq!(value.frequency.expect("fractional frequency").as_kilohertz(), 2_412_500);
            }
            other => panic!("unexpected capture {other}"),
        }
    }
}

#[test]
fn wireless_scalars_preserve_precision_and_native_bounds() {
    for (wire, khz, canonical) in [
        ("2412", 2_412_000, "2412"),
        ("2412.5", 2_412_500, "2412.5"),
        ("14.050", 14_050, "14.05"),
        ("0.001", 1, "0.001"),
    ] {
        let value: WirelessMhz = wire.parse().expect("exact MHz");
        assert_eq!(value.as_kilohertz(), khz);
        assert_eq!(value.to_string(), canonical);
        assert_eq!(value.to_string().parse::<WirelessMhz>().expect("round trip"), value);
    }
    for invalid in ["", "-1", "NaN", "1.", ".5", "1.0001", "1.2.3", "18446744073709551615"] {
        assert!(invalid.parse::<WirelessMhz>().is_err(), "{invalid}");
    }
    for wire in ["-120..120", "-90..-30", "0..0"] {
        let value: WirelessSignalRange = wire.parse().expect("native signal range");
        assert_eq!(value.to_string(), wire);
    }
    for invalid in ["-121..120", "-120..121", "-30..-90", "1..", "1...2"] {
        assert!(invalid.parse::<WirelessSignalRange>().is_err(), "{invalid}");
    }
    for wire in ["any", "all", "*FFFFFFFF", "*1", "wlan1"] {
        let value: WirelessInterfaceSelector = wire.parse().expect("interface selector");
        assert_eq!(value.to_string(), wire);
    }
    assert!("*".parse::<WirelessInterfaceSelector>().is_err());
    assert!("".parse::<WirelessInterfaceSelector>().is_err());
}

#[test]
fn native_keyed_algorithm_variants_decode_without_exposing_keys() {
    let captures: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/chr-wireless-private-algorithms.json"))
            .expect("public-only native algorithm captures");
    assert_eq!(captures.len(), 5);
    for capture in captures {
        assert_eq!(capture["accepted"], true);
        let row: Row = serde_json::from_value(capture["public_rows"][0].clone()).expect("native public row");
        let value: WirelessAccessList = strict(&row);
        let serialized = serde_json::to_value(value).expect("public model");
        assert_eq!(serialized["private-algo"], capture["algorithm"]);
        assert!(serialized.get("private-key").is_none());
    }
}

#[test]
fn native_time_restrictions_decode_and_disappear_after_unset() {
    let captures: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/chr-wireless-time-selection.json")).expect("native time captures");
    assert_eq!(captures.len(), 5);
    for capture in captures {
        assert_eq!(capture["router_os_version"], "6.49.20");
        let row: Row = serde_json::from_value(capture["rows"][0].clone()).expect("native time row");
        let value: WirelessAccessList = strict(&row);
        if capture["step"].as_str().expect("step").starts_with("set:") {
            let window = value.time.expect("configured time selection");
            assert_eq!(window.start().as_duration().as_secs(), 3600);
            assert_eq!(window.end().as_duration().as_secs(), 7200);
            assert_eq!(window.days(), &[WirelessWeekday::Mon]);
            assert_eq!(window.to_string(), "1h-2h,mon");
        } else {
            assert!(value.time.is_none());
        }
    }
    let clock: WirelessTimeWindow = "01:00:00-02:00:00,mon".parse().expect("clock spelling");
    assert_eq!(clock.to_string(), "1h-2h,mon");
    assert!(
        "0s-1d"
            .parse::<WirelessTimeWindow>()
            .expect("optional days")
            .days()
            .is_empty()
    );
    for invalid in ["", "1h", "1h-2d", "never-1h", "1h-2h,unknown", "1h-2h,"] {
        assert!(invalid.parse::<WirelessTimeWindow>().is_err(), "{invalid}");
    }
}

#[test]
fn native_unlimited_signal_grace_is_distinct_from_a_duration() {
    let captures: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/chr-wireless-access-domains.json"))
            .expect("native grace and VLAN captures");
    assert_eq!(captures.len(), 5);
    for capture in captures {
        let row: Row = serde_json::from_value(capture["rows"][0].clone()).expect("native policy row");
        let value: WirelessAccessList = strict(&row);
        if capture["field"] == "allow-signal-out-of-range" {
            let grace = value.allow_signal_out_of_range.expect("native signal grace");
            assert_eq!(
                grace.to_string(),
                capture["requested"].as_str().expect("native requested value")
            );
            assert_eq!(grace == WirelessSignalGrace::Always, capture["requested"] == "always");
        }
    }
    for invalid in ["never", "infinity", "forever", "-1s", ""] {
        assert!(invalid.parse::<WirelessSignalGrace>().is_err(), "{invalid}");
    }
}
