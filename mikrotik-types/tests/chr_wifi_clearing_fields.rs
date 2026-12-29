// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native disabled controller transitions; passphrase values remain sanitized.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::interface::WifiAccessListRule;
use mikrotik_types::api::interface::WifiMultiPassphrase;
use mikrotik_types::api::interface::WifiProvisioningRule;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    synthetic_fields: Vec<String>,
    row: Row,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_string())).unwrap();
    assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
    typed
}

fn captures() -> Vec<Capture> {
    serde_json::from_str(include_str!("fixtures/chr-wifi-clearing-fields.json")).unwrap()
}

#[test]
fn native_wifi_fields_preserve_duration_regex_and_cleared_values() {
    let mut witnessed = BTreeSet::new();
    for capture in captures() {
        let configured = match capture.command.as_str() {
            "/interface/wifi/access-list/print" => {
                assert!(capture.synthetic_fields.is_empty());
                let row = strict::<WifiAccessListRule>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.action.as_deref(), Some("reject"));
                if let Some(duration) = row.allow_signal_out_of_range {
                    assert_eq!(duration.as_duration(), Duration::from_secs(10));
                    true
                } else {
                    false
                }
            }
            "/interface/wifi/provisioning/print" => {
                assert!(capture.synthetic_fields.is_empty());
                let row = strict::<WifiProvisioningRule>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                assert_eq!(
                    row.master_configuration.as_deref(),
                    Some("audit-batch-wifi-clearing-parent")
                );
                if let Some(expression) = row.identity_regexp {
                    assert_eq!(expression, "^auditOwned$");
                    true
                } else {
                    false
                }
            }
            "/interface/wifi/security/multi-passphrase/print" => {
                assert_eq!(capture.synthetic_fields, ["passphrase"]);
                let row = strict::<WifiMultiPassphrase>(&capture.row);
                assert_eq!(row.disabled, Some(true));
                assert_eq!(row.isolation, Some(true));
                assert_eq!(row.expired, Some(false));
                let serialized = serde_json::to_value(&row).unwrap();
                assert!(serialized.get("passphrase").is_none());
                if let Some(vlan) = row.vlan_id {
                    assert!([4090, 4091].contains(&vlan));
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
            "/interface/wifi/access-list/print",
            "/interface/wifi/provisioning/print",
            "/interface/wifi/security/multi-passphrase/print",
        ] {
            for configured in [false, true] {
                assert!(witnessed.contains(&(version.into(), command.into(), configured)));
            }
        }
    }
}

#[test]
fn signal_range_duration_rejects_invalid_wire_text() {
    let mut row = captures()
        .into_iter()
        .find(|capture| capture.row.contains_key("allow-signal-out-of-range"))
        .unwrap()
        .row;
    row.insert("allow-signal-out-of-range".into(), "not-a-duration".into());
    assert!(deserialize_with_ignored::<WifiAccessListRule, _>(&row, |_| {}).is_err());
}
