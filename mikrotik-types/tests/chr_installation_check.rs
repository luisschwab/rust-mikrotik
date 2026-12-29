// SPDX-License-Identifier: MIT OR Apache-2.0

//! Installation-integrity progress captured from an owned v6 CHR.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::system::InstallationCheckProgress;
use serde_json::json;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

#[test]
fn captured_progress_decodes_every_field_and_keeps_the_final_result() {
    let capture: Capture = serde_json::from_str(include_str!("fixtures/chr-installation-check.json")).unwrap();
    assert_eq!(capture.router_os_version, "6.49.22");
    assert_eq!(capture.command, "/system/check-installation");
    assert_eq!(capture.rows.len(), 5);
    let mut results = Vec::new();
    for (index, row) in capture.rows.iter().enumerate() {
        let mut ignored = Vec::new();
        let progress: InstallationCheckProgress =
            deserialize_with_ignored(row, |key| ignored.push(key.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
        assert_eq!(progress.section.unwrap() as usize, index);
        results.push(progress.status.unwrap());
    }
    assert_eq!(results.last().unwrap(), "installation is ok");
}

#[test]
fn invalid_sections_fail_without_rejecting_unknown_diagnostic_text() {
    for section in ["-1", "not-a-section", "4294967296"] {
        assert!(serde_json::from_value::<InstallationCheckProgress>(json!({".section":section})).is_err());
    }
    let diagnostic: InstallationCheckProgress =
        serde_json::from_value(json!({"status":"future diagnostic text"})).unwrap();
    assert_eq!(diagnostic.section, None);
    assert_eq!(diagnostic.status.as_deref(), Some("future diagnostic text"));
}
