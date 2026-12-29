// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual SATA and `PCIe` block storage responses, before and after formatting.

use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::service::Disk;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    command: String,
    synthetic_fields: Vec<String>,
    row: Row,
}

#[test]
fn native_storage_rows_preserve_counters_filesystems_and_blank_placeholders() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-owned-disk-fields.json")).unwrap();
    let mut states = BTreeSet::new();
    for capture in captures {
        assert_eq!(capture.command, "/disk/print");
        assert!(capture.synthetic_fields.is_empty());
        let mut ignored = Vec::new();
        let disk: Disk = deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_string())).unwrap();
        assert!(ignored.is_empty(), "unconsumed fields: {ignored:?}");
        assert!(disk.id.is_some());
        assert!(disk.size.is_some());
        assert_eq!(disk.block_device, Some(true));
        states.insert(disk.mounted.unwrap());
        if disk.interface.as_deref() == Some("PCIe") {
            assert_eq!(disk.last_seen.as_deref(), Some(" "));
            assert!(disk.serial.is_none());
        } else {
            assert_eq!(disk.io_errors, Some(0));
            assert!(disk.io_ops.is_some_and(|ops| ops > 0));
            assert!(disk.serial.as_deref().unwrap().starts_with("audit-data-"));
        }
        if disk.mounted == Some(true) {
            assert_eq!(disk.fs.as_deref(), Some("ext4"));
            assert_eq!(disk.fs_label.as_deref(), Some("audit-owned-stor"));
            assert!(disk.fs_uuid.is_some());
        } else {
            assert_eq!(disk.fs.as_deref(), Some("-"));
        }
    }
    assert_eq!(states, BTreeSet::from([false, true]));
}

#[test]
fn malformed_io_counters_are_rejected() {
    for field in ["io-ops", "io-errors"] {
        for value in ["-1", "18446744073709551616", "invalid"] {
            let row = Row::from([(field.into(), value.into())]);
            assert!(deserialize_with_ignored::<Disk, _>(&row, |_| {}).is_err());
        }
    }
}
