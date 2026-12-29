// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native `NVMe` health fields discovered through private QEMU-owned media.

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::service::Disk;

#[path = "support/router_os_row.rs"]
mod capture;
use capture::Capture;

#[test]
fn native_nvme_rows_decode_all_health_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-nvme-disk-rows.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "7.20.7" | "7.20.8"));
        let mut ignored = Vec::new();
        let disk = deserialize_with_ignored::<Disk, _>(&capture.row, |field| ignored.push(field.to_string())).unwrap();
        assert!(ignored.is_empty());
        assert_eq!(disk.model.as_deref(), Some("QEMU NVMe Ctrl"));
        assert_eq!(disk.temperature, Some(50));
        assert_eq!(disk.warning_temperature, Some(70));
        assert_eq!(disk.critical_temperature, Some(100));
        assert_eq!(disk.available_spare, Some(0));
        assert_eq!(disk.available_spare_threshold, Some(0));
        assert_eq!(disk.percentage_used, Some(0));
        assert_eq!(disk.critical_warning.as_deref(), Some(""));
        assert_eq!(disk.host_read_bytes, Some(512_000));
        assert_eq!(disk.host_read_cmds, Some(7));
        assert_eq!(disk.host_write_bytes, Some(0));
        assert_eq!(disk.host_write_cmds, Some(0));
        assert_eq!(disk.power_cycles, Some(0));
        assert_eq!(disk.unrecovered_integrity_errors, Some(0));
        assert_eq!(disk.unsafe_shutdowns, Some(0));
        assert_eq!(disk.controller_busy_time.as_ref().unwrap().to_string(), "0s");
        assert_eq!(disk.power_on_time.as_ref().unwrap().to_string(), "0s");
        assert_eq!(disk.warning_temperature_time.as_ref().unwrap().to_string(), "0s");
        assert_eq!(disk.critical_temperature_time.as_ref().unwrap().to_string(), "0s");
    }
}

#[test]
fn health_numbers_reject_malformed_and_out_of_range_wire_values() {
    for (field, value) in [
        ("host-read-cmds", "-1"),
        ("host-write-bytes", "18446744073709551616"),
        ("temperature", "NaN"),
        ("percentage-used", "256"),
        ("power-on-time", "not-a-duration"),
    ] {
        let row = Row::from([(field.into(), value.into())]);
        assert!(deserialize_with_ignored::<Disk, _>(&row, |_| {}).is_err());
    }
    // Endurance consumed is not a remaining-capacity percentage and can exceed 100.
    let row = Row::from([
        ("percentage-used".into(), "150".into()),
        ("temperature".into(), "-5".into()),
    ]);
    let disk = deserialize_with_ignored::<Disk, _>(&row, |_| {}).unwrap();
    assert_eq!(disk.percentage_used, Some(150));
    assert_eq!(disk.temperature, Some(-5));
}
