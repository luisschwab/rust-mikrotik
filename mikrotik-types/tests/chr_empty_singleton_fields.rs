// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit empty configuration values and private secrets captured from an owned CHR.

use mikrotik_types::Row;
use mikrotik_types::api::interface::InterfaceL2tpServerServer;
use mikrotik_types::api::interface::InterfaceList;
use mikrotik_types::api::ip::Dns;
use mikrotik_types::api::service::PppProfile;
use mikrotik_types::api::tool::BandwidthServer;
use mikrotik_types::api::tool::Romon;
use mikrotik_types::api::tool::RomonPort;
use mikrotik_types::api::user::UserAaa;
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
        if matches!(field.as_str(), "secrets" | "ipsec-secret" | "on-up" | "on-down") {
            assert!(serialized.get(field).is_none(), "secret must not be public");
        } else {
            assert!(serialized.get(field).is_some(), "unmodeled captured field {field}");
        }
    }
    let roundtrip: T = serde_json::from_value(serialized).unwrap();
    assert_eq!(
        serde_json::to_value(&typed).unwrap(),
        serde_json::to_value(roundtrip).unwrap()
    );
    typed
}

#[test]
fn captured_explicit_empty_configuration_fields_are_modeled() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-empty-singleton-fields.json")).unwrap();
    assert_eq!(captures.len(), 8);
    for capture in captures {
        assert_eq!(capture.version, "7.24.5");
        for row in capture.rows {
            match capture.command.as_str() {
                "/interface/list/print" => {
                    checked::<InterfaceList>(&row);
                }
                "/ip/dns/print" => {
                    checked::<Dns>(&row);
                }
                "/ppp/profile/print" => {
                    let typed = checked::<PppProfile>(&row);
                    assert!(typed.on_up.is_some());
                    assert!(typed.on_down.is_some());
                }
                "/tool/bandwidth-server/print" => {
                    checked::<BandwidthServer>(&row);
                }
                "/tool/romon/print" => {
                    assert!(checked::<Romon>(&row).secrets.is_some());
                }
                "/tool/romon/port/print" => {
                    assert!(checked::<RomonPort>(&row).secrets.is_some());
                }
                "/interface/l2tp-server/server/print" => {
                    assert!(checked::<InterfaceL2tpServerServer>(&row).ipsec_secret.is_some());
                }
                "/user/aaa/print" => {
                    checked::<UserAaa>(&row);
                }
                command => panic!("unexpected capture {command}"),
            }
        }
    }
}

#[test]
fn authentication_secrets_are_redacted_when_populated() {
    let secret = "fixture-authentication-key-not-public";
    let row = Row::from([("secrets".into(), secret.into())]);
    assert!(!format!("{:?}", checked::<Romon>(&row)).contains(secret));
    assert!(!format!("{:?}", checked::<RomonPort>(&row)).contains(secret));
    let row = Row::from([("ipsec-secret".into(), secret.into())]);
    assert!(!format!("{:?}", checked::<InterfaceL2tpServerServer>(&row)).contains(secret));
}
