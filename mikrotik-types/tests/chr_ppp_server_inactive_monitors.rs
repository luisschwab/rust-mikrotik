// SPDX-License-Identifier: MIT OR Apache-2.0

//! Both major releases return an account-only monitor row for inactive bindings.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::PppServerMonitor;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    row: Row,
}

#[test]
fn native_inactive_server_monitors_preserve_selected_users_without_ignored_fields() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-ppp-server-inactive-monitors.json")).unwrap();
    assert_eq!(captures.len(), 10);
    for capture in captures {
        assert!(capture.router_os_version.starts_with('6') || capture.router_os_version.starts_with('7'));
        assert!(capture.command.ends_with("-server/monitor"));
        let mut ignored = Vec::new();
        let row: PppServerMonitor =
            deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty());
        assert_eq!(row.user.as_deref(), Some("auditCaptureInactiveUser"));
        if capture.command == "/interface/pppoe-server/monitor" {
            assert_eq!(
                row.service.as_deref(),
                Some(if capture.router_os_version.starts_with('6') {
                    ""
                } else {
                    "auditCaptureService"
                })
            );
        } else {
            assert!(row.service.is_none());
        }
    }
}
