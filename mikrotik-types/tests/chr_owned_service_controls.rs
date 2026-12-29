// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured independent v6/v7 service lifecycles consume every returned field.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::IpIpsecPolicyGroup;
use mikrotik_types::api::ip::IpsecModeConfig;
use mikrotik_types::api::ip::TftpRule;
use mikrotik_types::api::service::RadiusServer;
use serde::de::DeserializeOwned;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
    value
}

#[test]
fn native_service_transitions_and_version_specific_radius_fields_are_typed() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-service-controls.json")).unwrap();
    let mut seen = BTreeSet::new();
    let mut enabled = BTreeSet::new();
    for capture in captures {
        for row in capture.rows {
            seen.insert((capture.router_os_version.clone(), capture.command.clone()));
            match capture.command.as_str() {
                "/ip/ipsec/mode-config/print" => {
                    let value = strict::<IpsecModeConfig>(&row);
                    assert_eq!(value.responder, Some(false));
                }
                "/ip/ipsec/policy/group/print" => {
                    strict::<IpIpsecPolicyGroup>(&row);
                }
                "/ip/tftp/print" => {
                    let value = strict::<TftpRule>(&row);
                    assert_eq!(value.allow, Some(false));
                    if value.disabled == Some(false) {
                        enabled.insert((capture.router_os_version.clone(), capture.command.clone()));
                    }
                }
                "/radius/print" => {
                    let value = strict::<RadiusServer>(&row);
                    assert!(value.timeout.is_some());
                    if let Some(timeout) = value.radsec_timeout {
                        assert_eq!(timeout.as_duration(), Duration::from_millis(3300));
                        assert_eq!(value.status.as_deref(), Some(""));
                    }
                    if value.disabled == Some(false) {
                        enabled.insert((capture.router_os_version.clone(), capture.command.clone()));
                    }
                }
                _ => panic!("unexpected service endpoint"),
            }
        }
    }
    assert_eq!(seen.len(), 8);
    assert_eq!(enabled.len(), 4);
}

#[test]
fn radius_rejects_malformed_timeout_domains_and_accepts_native_clock_rendering() {
    for field in ["timeout", "radsec-timeout"] {
        for invalid in ["yesterday", "-1s"] {
            let row = Row::from([(field.into(), invalid.into())]);
            assert!(deserialize_with_ignored::<RadiusServer, _>(&row, |_| {}).is_err());
        }
        let row = Row::from([(field.into(), "00:00:01.100".into())]);
        let value = strict::<RadiusServer>(&row);
        let timeout = if field == "timeout" {
            value.timeout
        } else {
            value.radsec_timeout
        };
        assert_eq!(timeout.unwrap().as_duration(), Duration::from_millis(1100));
    }
}
