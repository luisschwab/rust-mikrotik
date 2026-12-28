// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real sleeping-job handles survive typed getters and selective cancellation.

use std::collections::BTreeMap;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::system::ScriptJob;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    version: String,
    command: String,
    rows: Vec<Row>,
    completion: Row,
    traps: Vec<Row>,
}

#[test]
fn owned_job_handles_getters_and_deletions_preserve_strict_rows() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-held-script-jobs.json")).unwrap();
    let mut handles: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut observed: BTreeMap<String, Vec<Vec<ScriptJob>>> = BTreeMap::new();
    let mut getters = 0;
    for capture in captures {
        assert!(capture.traps.is_empty());
        if capture.command == "/execute" {
            handles
                .entry(capture.version)
                .or_default()
                .push(capture.completion["ret"].clone());
            continue;
        }
        if capture.command == "/system/script/job/get" {
            assert!(capture.rows.is_empty());
            assert_eq!(capture.completion["ret"], "admin");
            getters += 1;
        }
        if capture.command == "/system/script/job/print" {
            let mut rows = Vec::new();
            for row in capture.rows {
                let mut ignored = Vec::new();
                let typed: ScriptJob = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert!(ignored.is_empty(), "{ignored:?}");
                assert!(typed.id.is_some());
                assert_eq!(typed.owner.as_deref(), Some("admin"));
                assert!(typed.policy.iter().any(|policy| policy == "read"));
                assert!(typed.started.is_some());
                rows.push(typed);
            }
            observed.entry(capture.version).or_default().push(rows);
        }
    }
    assert_eq!(handles.len(), 2);
    assert_eq!(getters, 3);
    for (version, handles) in handles {
        assert_eq!(handles.len(), 2);
        assert_ne!(handles[0], handles[1]);
        let prints = &observed[&version];
        assert!(prints.iter().any(|rows| handles.iter().all(|id| {
            rows.iter()
                .any(|job| job.id.as_ref().is_some_and(|actual| actual.to_string() == *id))
        })));
        assert!(prints.last().unwrap().iter().all(|job| {
            !handles
                .iter()
                .any(|id| job.id.as_ref().is_some_and(|actual| actual.to_string() == *id))
        }));
        if version == "6.49.22" {
            assert!(prints.iter().any(|rows| {
                !rows
                    .iter()
                    .any(|job| job.id.as_ref().is_some_and(|actual| actual.to_string() == handles[0]))
                    && rows
                        .iter()
                        .any(|job| job.id.as_ref().is_some_and(|actual| actual.to_string() == handles[1]))
            }));
        }
    }
}
