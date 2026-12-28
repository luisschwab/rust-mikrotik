// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native API buffer queries and targeted clearing preserve independent typed rows.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::system::LogEntry;
use mikrotik_types::api::system::LoggingAction;
use serde::Deserialize;

#[derive(Deserialize)]
struct Response {
    command: String,
    rows: Vec<Row>,
    traps: Vec<Row>,
}

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    responses: Vec<Response>,
}

#[test]
fn separate_buffers_clear_only_owned_target_or_report_explicit_absence() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-owned-memory-buffers.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        let mut prints = Vec::new();
        let mut clears = 0;
        for response in capture.responses {
            if response.command == "/system/logging/action/clear" {
                clears += 1;
                if capture.router_os_version.starts_with("6.") {
                    assert_eq!(response.traps[0]["message"], "no such command");
                } else {
                    assert!(response.traps.is_empty());
                    assert_eq!(response.rows, vec![Row::new()]);
                }
                continue;
            }
            assert!(response.traps.is_empty());
            if response.command == "/system/logging/action/print" {
                for row in response.rows {
                    let mut ignored = Vec::new();
                    let action: LoggingAction =
                        deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                    assert!(ignored.is_empty(), "{ignored:?}");
                    if action
                        .name
                        .as_deref()
                        .is_some_and(|name| name.starts_with("auditMemory"))
                    {
                        assert_eq!(action.target.as_deref(), Some("memory"));
                        assert_eq!(action.memory_lines, Some(32));
                    }
                }
            } else if response.command == "/log/print" {
                let rows: Vec<LogEntry> = response
                    .rows
                    .iter()
                    .map(|row| {
                        let mut ignored = Vec::new();
                        let entry = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
                        assert!(ignored.is_empty(), "{ignored:?}");
                        entry
                    })
                    .collect();
                prints.push(rows);
            }
        }
        assert_eq!(clears, 1);
        assert_eq!(prints.len(), 4);
        for rows in &prints[..2] {
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].message.as_deref(), Some("audit-buffer-first"));
            assert_eq!(rows[1].message.as_deref(), Some("audit-buffer-second"));
        }
        assert!(
            prints[0]
                .iter()
                .all(|row| prints[1].iter().all(|peer| peer.id != row.id))
        );
        assert_eq!(prints[1], prints[3]);
        if capture.router_os_version.starts_with("6.") {
            assert_eq!(prints[0], prints[2]);
        } else {
            assert!(prints[2].is_empty());
        }
    }
}
