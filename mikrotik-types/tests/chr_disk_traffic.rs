// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict native one-shot storage monitor replies.

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::service::DiskTraffic;

#[test]
fn native_disk_monitor_decodes_every_observed_counter_and_duration() {
    let row: Row = serde_json::from_str(include_str!("fixtures/chr-disk-traffic.json")).unwrap();
    let mut ignored = Vec::new();
    let traffic: DiskTraffic = deserialize_with_ignored(&row, |field| ignored.push(field.to_string())).unwrap();
    assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
    assert_eq!(traffic.slot.as_deref(), Some("sata2"));
    assert_eq!(traffic.read_ops, Some(17));
    assert_eq!(traffic.read_bytes, Some(51_200));
    assert_eq!(traffic.io_ops, Some(87));
    assert_eq!(traffic.write_ops, Some(0));
    assert_eq!(traffic.active_time, Some("130ms".parse().unwrap()));
    assert_eq!(traffic.read_time, Some("191ms".parse().unwrap()));
}

#[test]
fn native_disk_monitor_rejects_invalid_numeric_and_duration_domains() {
    for field in ["read-ops", "write-bytes", "io-errors", "read-rate"] {
        for value in ["-1", "18446744073709551616", "invalid"] {
            let row = Row::from([(field.into(), value.into())]);
            assert!(deserialize_with_ignored::<DiskTraffic, _>(&row, |_| {}).is_err());
        }
    }
    let row = Row::from([("read-time".into(), "invalid".into())]);
    assert!(deserialize_with_ignored::<DiskTraffic, _>(&row, |_| {}).is_err());
}
