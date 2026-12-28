// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native scan data acknowledgments have no fields; inventory readback proves discovery.

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::service::DiskScanResponse;

#[path = "support/router_os_row.rs"]
mod capture;
use capture::Capture;

#[test]
fn native_scan_acknowledgments_are_empty_and_reject_future_unmodeled_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-disk-scan-responses.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "7.20.8" | "7.24.5"));
        assert!(capture.row.is_empty());
        let mut ignored = Vec::new();
        deserialize_with_ignored::<DiskScanResponse, _>(&capture.row, |field| ignored.push(field.to_string())).unwrap();
        assert!(ignored.is_empty());
    }
    let unexpected = Row::from([("future-field".into(), "unexpected-native-data".into())]);
    assert!(deserialize_with_ignored::<DiskScanResponse, _>(&unexpected, |_| {}).is_err());
}
