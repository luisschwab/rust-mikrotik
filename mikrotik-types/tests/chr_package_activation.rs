// SPDX-License-Identifier: MIT OR Apache-2.0

//! v6 IPv6 package states before scheduling and after an owned software reboot.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::system::Package;
use mikrotik_types::primitives::PackageScheduledAction;
use serde::Deserialize;

#[test]
fn captured_explicit_empty_schedules_do_not_block_installed_package_activation() {
    let capture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/chr-package-empty-schedule.json")).unwrap();
    let rows: Vec<Row> = serde_json::from_value(capture["rows"].clone()).unwrap();
    assert!(!rows.is_empty());
    let mut ipv6 = 0;
    for row in rows {
        assert_eq!(row["scheduled"], "");
        let package: Package = deserialize_with_ignored(&row, |field| panic!("unexpected field {field}")).unwrap();
        assert!(package.scheduled.is_none());
        if package.name.as_deref() == Some("ipv6") {
            assert_eq!(package.disabled, Some(true));
            ipv6 += 1;
        }
    }
    assert_eq!(ipv6, 1);
}

#[derive(Deserialize)]
struct Capture {
    phase: String,
    rows: Vec<Row>,
}

#[test]
fn scheduled_package_activation_decodes_without_treating_a_schedule_as_enabled() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-ipv6-package-activation.json")).unwrap();
    assert_eq!(captures.len(), 6);
    for capture in captures {
        let mut ignored = Vec::new();
        let package: Package =
            deserialize_with_ignored(&capture.rows[0], |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled package fields: {ignored:?}");
        assert_eq!(package.name.as_deref(), Some("ipv6"));
        match capture.phase.as_str() {
            "before" => {
                assert_eq!(package.disabled, Some(true));
                assert!(package.scheduled.is_none());
            }
            "scheduled" => {
                assert_eq!(package.disabled, Some(true));
                assert_eq!(package.scheduled, Some(PackageScheduledAction::Enable));
            }
            "enabled" => {
                assert_eq!(package.disabled, Some(false));
                assert!(package.scheduled.is_none());
            }
            other => panic!("unexpected package state {other}"),
        }
    }
}

#[test]
fn package_action_domains_preserve_documented_and_future_wire_labels() {
    for label in [
        "scheduled for enable",
        "scheduled for disable",
        "scheduled for uninstall",
        "future action",
    ] {
        let action: PackageScheduledAction = label.parse().unwrap();
        assert_eq!(action.to_string(), label);
        assert_eq!(
            serde_json::from_value::<PackageScheduledAction>(serde_json::to_value(&action).unwrap()).unwrap(),
            action
        );
    }
}
