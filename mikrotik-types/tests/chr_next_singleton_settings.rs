// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned v6/v7 setting captures must retain every observed response field.

use mikrotik_types::Row;
use mikrotik_types::api::ip::IpCloudAdvanced;
use mikrotik_types::api::ip::IpServiceWebserver;
use mikrotik_types::api::ip::Ipv6NdPrefixDefault;
use mikrotik_types::api::ip::Ipv6NdSettings;
use mikrotik_types::api::routing::RoutingSettings;
use mikrotik_types::api::system::Clock;
use mikrotik_types::api::user::UserSettings;
use mikrotik_types::deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

fn retained<T: DeserializeOwned + Serialize>(row: &Row) -> T {
    let typed = deserialize::<T>(row).unwrap();
    let serialized = serde_json::to_value(&typed).unwrap();
    for field in row.keys() {
        assert!(serialized.get(field).is_some(), "unmodeled captured field {field}");
    }
    typed
}

#[test]
fn captured_settings_retain_fields_and_decode_known_scalar_semantics() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-next-singleton-settings.json")).unwrap();
    let mut checked = 0;
    for capture in captures {
        assert!(matches!(capture.version.as_str(), "7.24.5" | "6.49.22"));
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/settings/print" => {
                    let typed = retained::<RoutingSettings>(&row);
                    assert!(matches!(typed.check_gateway_ping_count, Some(2 | 3)));
                }
                "/user/settings/print" => {
                    let typed = retained::<UserSettings>(&row);
                    assert!(matches!(typed.minimum_password_length, Some(0 | 2)));
                }
                "/system/clock/print" => {
                    let typed = retained::<Clock>(&row);
                    assert!(typed.date.is_some());
                    assert!(typed.time.is_some());
                    assert_eq!(typed.time_zone_autodetect, Some(row["time-zone-autodetect"] == "true"));
                }
                "/ip/cloud/advanced/print" => {
                    let typed = retained::<IpCloudAdvanced>(&row);
                    assert_eq!(typed.use_local_address, Some(row["use-local-address"] == "true"));
                }
                "/ipv6/nd/settings/print" => {
                    let typed = retained::<Ipv6NdSettings>(&row);
                    assert!(matches!(typed.router_advertisement_route_distance, Some(1 | 5)));
                    assert!(typed.router_advertisement_ignored_options.is_empty());
                }
                "/ipv6/nd/prefix/default/print" => {
                    let typed = retained::<Ipv6NdPrefixDefault>(&row);
                    assert_eq!(typed.autonomous, Some(row["autonomous"] == "true"));
                    assert_eq!(typed.dhcp6_pd_preferred, Some(false));
                    assert_eq!(typed.valid_lifetime.unwrap().as_duration().as_secs(), 30 * 86_400);
                    assert_eq!(typed.preferred_lifetime.unwrap().as_duration().as_secs(), 7 * 86_400);
                }
                "/ip/service/webserver/print" => {
                    let typed = retained::<IpServiceWebserver>(&row);
                    assert_eq!(typed.graphs_plain, Some(row["graphs-plain"] == "true"));
                }
                _ => continue,
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 27);
}

#[test]
fn captured_webserver_reset_is_an_accepted_no_op_on_nondefault_settings() {
    let captures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/chr-next-singleton-settings.json")).unwrap();
    let calls = captures.as_array().unwrap();
    let index = calls
        .iter()
        .position(|call| call["command"] == "/ip/service/webserver/reset")
        .unwrap();
    assert_eq!(calls[index]["traps"], serde_json::json!([]));
    let before = &calls[index - 1]["rows"];
    let after = &calls[index + 1]["rows"];
    assert_eq!(before, after);
    assert_eq!(after[0]["graphs-plain"], "false");
}
