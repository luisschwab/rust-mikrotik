// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native worker-enabled storage tests, including aggregate and positive individual samples.

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::service::DiskTestDirection;
use mikrotik_types::api::service::DiskTestKind;
use mikrotik_types::api::service::DiskTestPattern;
use mikrotik_types::api::service::DiskTestProgress;
use mikrotik_types::api::service::DiskTestSequence;

#[test]
fn native_disk_test_consumes_all_fields_and_preserves_positive_io_samples() {
    let rows: Vec<Row> = serde_json::from_str(include_str!("fixtures/chr-disk-test-progress.json")).unwrap();
    let mut positive_sample = false;
    let mut total = false;
    for row in rows {
        let mut ignored = Vec::new();
        let progress: DiskTestProgress =
            deserialize_with_ignored(&row, |field| ignored.push(field.to_string())).unwrap();
        assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
        assert_eq!(progress.dir, Some(DiskTestDirection::Read));
        assert_eq!(progress.pattern, Some(DiskTestPattern::Sequential));
        assert_eq!(progress.kind, Some(DiskTestKind::Device));
        assert_eq!(progress.disk.as_deref(), Some("sata2"));
        assert_eq!(progress.bsize.unwrap().bytes(), 65_536);
        total |= progress.seq == Some(DiskTestSequence::Total);
        positive_sample |= progress.seq == Some(DiskTestSequence::Sample(0))
            && progress.bytes.is_some_and(|bytes| bytes.bytes() == 67_043_328)
            && progress.iops == Some(1_023)
            && progress.rate == Some(536_346_624);
    }
    assert!(positive_sample);
    assert!(total);
}

#[test]
fn invalid_disk_test_counters_sequences_and_closed_choices_are_rejected() {
    for (field, value) in [
        ("iops", "-1"),
        ("rate", "18446744073709551616"),
        ("bsize", "invalid"),
        ("thread", "4294967296"),
        ("seq", "-1"),
        ("seq", "4294967296"),
        ("seq", "unknown"),
        ("dir", "erase"),
        ("pattern", "invalid"),
        ("type", "invalid"),
    ] {
        let row = Row::from([(field.into(), value.into())]);
        assert!(deserialize_with_ignored::<DiskTestProgress, _>(&row, |_| {}).is_err());
    }
}

#[test]
fn native_random_read_progress_consumes_every_field_and_proves_positive_io() {
    let rows: Vec<Row> = serde_json::from_str(include_str!("fixtures/chr-disk-test-random-progress.json")).unwrap();
    let mut positive = false;
    for row in rows {
        let mut ignored = Vec::new();
        let progress: DiskTestProgress =
            deserialize_with_ignored(&row, |field| ignored.push(field.to_string())).unwrap();
        assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
        assert_eq!(progress.pattern, Some(DiskTestPattern::Random));
        assert_eq!(progress.dir, Some(DiskTestDirection::Read));
        assert_eq!(progress.kind, Some(DiskTestKind::Device));
        assert_eq!(progress.disk.as_deref(), Some("sata2"));
        assert_eq!(progress.bsize.unwrap().bytes(), 65_536);
        positive |= progress.seq == Some(DiskTestSequence::Sample(0))
            && progress.bytes.is_some_and(|bytes| bytes.bytes() > 0)
            && progress.iops.is_some_and(|count| count > 0)
            && progress.rate.is_some_and(|rate| rate > 0);
    }
    assert!(positive);
    assert_eq!("random".parse::<DiskTestPattern>().unwrap(), DiskTestPattern::Random);
    assert_eq!(
        "sequential".parse::<DiskTestPattern>().unwrap(),
        DiskTestPattern::Sequential
    );
    assert!("unsupported".parse::<DiskTestPattern>().is_err());
}
