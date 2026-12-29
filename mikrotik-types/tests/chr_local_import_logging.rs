// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured local imports and all four logging severities retain strict models.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::system::LogEntry;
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
fn captured_imports_create_distinct_bridges_and_logs_keep_severity() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-local-import-logging.json")).unwrap();
    let mut imports = 0;
    let mut bridges = 0;
    let mut levels = std::collections::BTreeSet::new();
    for capture in captures {
        assert!(matches!(capture.version.as_str(), "7.24.5" | "6.49.22"));
        assert!(capture.traps.is_empty());
        if capture.command == "/import" {
            assert!(capture.rows.is_empty());
            if capture.version == "6.49.22" {
                assert!(capture.completion.is_empty());
            } else {
                assert_eq!(capture.completion["ret"], "true");
            }
            imports += 1;
        }
        for row in capture.rows {
            let mut ignored = Vec::new();
            if capture.command == "/interface/bridge/print" {
                let typed: Bridge = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert!(typed.id.is_some());
                assert!(matches!(
                    typed.name.as_ref().unwrap().as_str(),
                    "audit-import-first" | "audit-import-peer"
                ));
                assert!(matches!(typed.comment.as_deref(), Some("audit-first" | "audit-peer")));
                bridges += 1;
            } else if capture.command == "/log/print" {
                let typed: LogEntry = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert!(typed.id.is_some());
                if let Some(message) = typed.message.filter(|message| message.contains("audit-log-")) {
                    let severity = message.rsplit('-').next().unwrap();
                    assert!(typed.topics.iter().any(|topic| topic == severity));
                    assert!(typed.topics.iter().any(|topic| topic == "script"));
                    levels.insert(severity.to_owned());
                }
            } else {
                panic!("unexpected captured command");
            }
            assert!(ignored.is_empty(), "{ignored:?}");
        }
    }
    assert_eq!(imports, 2);
    assert_eq!(bridges, 4);
    assert_eq!(
        levels,
        ["debug", "error", "info", "warning"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );
}
