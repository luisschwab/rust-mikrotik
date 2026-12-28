// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual singleton transitions preserve strict fields and redact SMTP credentials.

use core::net::IpAddr;
use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::service::RadiusIncoming;
use mikrotik_types::api::snmp::Snmp;
use mikrotik_types::api::tool::Email;
use mikrotik_types::api::tool::Graphing;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    version: String,
    command: String,
    rows: Vec<Row>,
    traps: Vec<Row>,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
    value
}

#[test]
fn captures_cover_target_lists_private_credentials_and_typed_intervals() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-four-settings-transitions.json")).unwrap();
    let mut targets = 0;
    let mut credentials = 0;
    let mut intervals = 0;
    let mut ports = 0;
    let mut unavailable = 0;
    for capture in captures {
        if !capture.traps.is_empty() {
            assert_eq!(capture.version, "6.49.22");
            assert!(capture.command.ends_with("/reset"));
            assert_eq!(capture.traps[0]["message"], "no such command");
            unavailable += 1;
        }
        for row in capture.rows {
            match capture.command.as_str() {
                "/snmp/print" => {
                    let value: Snmp = strict(&row);
                    if !value.trap_target.is_empty() {
                        assert_eq!(value.trap_target.len(), 2);
                        assert_eq!(value.trap_target[0], "192.0.2.90".parse::<IpAddr>().unwrap());
                        assert_eq!(value.trap_target[1].is_ipv6(), capture.version.starts_with("7."));
                        if capture.version.starts_with("7.") {
                            assert_eq!(value.engine_id_suffix.as_deref(), Some("auditEngineSuffix"));
                        }
                        targets += 1;
                    }
                    assert!(
                        !serde_json::to_value(&value)
                            .unwrap()
                            .as_object()
                            .unwrap()
                            .contains_key("trap-community")
                    );
                }
                "/tool/e-mail/print" => {
                    let value: Email = strict(&row);
                    if value.user.as_deref() == Some("audit-user@example.invalid") {
                        assert_eq!(
                            value.password.as_ref().unwrap().expose_secret(),
                            "audit-public-test-password"
                        );
                        assert!(!format!("{value:?}").contains("audit-public-test-password"));
                        credentials += 1;
                    }
                    assert!(
                        !serde_json::to_value(&value)
                            .unwrap()
                            .as_object()
                            .unwrap()
                            .contains_key("password")
                    );
                }
                "/tool/graphing/print" => {
                    let value: Graphing = strict(&row);
                    assert_eq!(value.store_every.unwrap().as_duration(), Duration::from_secs(300));
                    assert!([300, 301, 302].contains(&value.page_refresh.unwrap().as_duration().as_secs()));
                    intervals += 1;
                }
                "/radius/incoming/print" => {
                    let value: RadiusIncoming = strict(&row);
                    assert_eq!(value.accept, Some(false));
                    assert!([3797, 3798, 3799].contains(&value.port.unwrap()));
                    ports += 1;
                }
                _ => {}
            }
        }
    }
    assert_eq!((targets, credentials, intervals, ports, unavailable), (2, 2, 8, 8, 4));
}
