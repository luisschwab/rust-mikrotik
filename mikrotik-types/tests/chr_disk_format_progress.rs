// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real terminal-style native filesystem creation progress.

use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::service::DiskFormatProgress;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    command: String,
    synthetic_fields: Vec<String>,
    row: Row,
}

#[test]
fn native_format_sections_and_completion_output_are_consumed_strictly() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-disk-format-progress.json")).unwrap();
    let mut sections = BTreeSet::new();
    let mut completed = false;
    let mut legacy_percentages = BTreeSet::new();
    for capture in captures {
        assert!(matches!(
            capture.command.as_str(),
            "/disk/format" | "/disk/format-drive"
        ));
        assert!(capture.synthetic_fields.is_empty());
        let mut ignored = Vec::new();
        let progress: DiskFormatProgress =
            deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_string())).unwrap();
        assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
        sections.insert(progress.section.unwrap());
        completed |= progress.output.is_some_and(|output| output.ends_with("format done"));
        if let Some(percent) = progress.formatted {
            legacy_percentages.insert(percent);
        }
    }
    assert_eq!(sections, BTreeSet::from([0, 1, 2]));
    assert!(completed);
    assert_eq!(legacy_percentages, BTreeSet::from([0, 100]));
}

#[test]
fn invalid_format_section_numbers_are_not_silently_ignored() {
    for value in ["-1", "4294967296", "invalid"] {
        let row = Row::from([(".section".into(), value.into())]);
        assert!(deserialize_with_ignored::<DiskFormatProgress, _>(&row, |_| {}).is_err());
    }
}

#[test]
fn invalid_legacy_percentages_are_rejected() {
    for value in ["-1", "256", "invalid"] {
        let row = Row::from([("formatted".into(), value.into())]);
        assert!(deserialize_with_ignored::<DiskFormatProgress, _>(&row, |_| {}).is_err());
    }
}
