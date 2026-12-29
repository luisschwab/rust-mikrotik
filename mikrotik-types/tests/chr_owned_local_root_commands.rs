// SPDX-License-Identifier: MIT OR Apache-2.0

//! Actual software-only root captures on both CHR architecture profiles.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::system::HistoryEntry;
use mikrotik_types::api::tool::PingResult;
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
fn local_echoes_decode_strictly_and_history_commands_remain_private() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-local-root-commands.json")).unwrap();
    let mut histories = 0;
    let mut echoes = 0;
    let mut resolutions = 0;
    for capture in captures {
        assert!(matches!(capture.version.as_str(), "7.24.5" | "6.49.22"));
        if capture.command == "/resolve" && !capture.traps.is_empty() {
            assert_eq!(capture.version, "6.49.22");
            assert_eq!(capture.traps[0]["message"], "unknown parameter");
            assert!(!capture.completion.contains_key("ret"));
            continue;
        }
        if capture.command == "/resolve" {
            assert!(capture.rows.is_empty());
            assert!(matches!(
                capture.completion["ret"].as_str(),
                "192.0.2.200" | "192.0.2.201"
            ));
            resolutions += 1;
        }
        for (index, row) in capture.rows.iter().enumerate() {
            let mut ignored = Vec::new();
            match capture.command.as_str() {
                "/system/history/print" => {
                    let typed: HistoryEntry =
                        deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
                    assert!(ignored.is_empty(), "unknown history fields: {ignored:?}");
                    assert!(typed.time.is_some());
                    assert!(typed.id.is_some());
                    let serialized = serde_json::to_value(&typed).unwrap();
                    assert!(serialized.get("undo").is_none());
                    assert!(serialized.get("redo").is_none());
                    let debug = format!("{typed:?}");
                    for (field, secret) in [("redo", &typed.redo), ("undo", &typed.undo)] {
                        if let Some(secret) = secret {
                            assert_eq!(secret.expose_secret(), row[field]);
                            assert!(!debug.contains(secret.expose_secret()));
                        }
                    }
                    histories += 1;
                }
                "/ping" | "/tool/ping" => {
                    let typed: PingResult =
                        deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
                    assert!(ignored.is_empty(), "unknown ping fields: {ignored:?}");
                    assert_eq!(typed.host.unwrap().to_string(), "127.0.0.1");
                    assert_eq!(typed.seq, Some(index as u64));
                    assert_eq!(typed.sent, Some(index as u64 + 1));
                    assert_eq!(typed.received, typed.sent);
                    assert_eq!(typed.packet_loss.unwrap().as_percent(), 0.0);
                    assert!(typed.time.is_some());
                    echoes += 1;
                }
                _ => {}
            }
        }
    }
    assert_eq!(histories, 18);
    assert_eq!(echoes, 6);
    assert_eq!(resolutions, 4);
}

#[test]
fn captured_undo_removes_the_owned_bridge_and_redo_restores_its_identity() {
    let captures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/chr-owned-local-root-commands.json")).unwrap();
    for version in ["7.24.5", "6.49.22"] {
        let calls: Vec<_> = captures
            .as_array()
            .unwrap()
            .iter()
            .filter(|call| call["version"] == version)
            .collect();
        let added = calls
            .iter()
            .find(|call| call["command"] == "/interface/bridge/add")
            .unwrap();
        let undo = calls.iter().position(|call| call["command"] == "/undo").unwrap();
        let redo = calls.iter().position(|call| call["command"] == "/redo").unwrap();
        assert_eq!(calls[undo]["traps"], serde_json::json!([]));
        assert_eq!(calls[undo + 1]["rows"], serde_json::json!([]));
        assert_eq!(calls[redo]["traps"], serde_json::json!([]));
        assert_eq!(calls[redo + 1]["rows"][0]["name"], "audit-undo-bridge");
        assert_eq!(calls[redo + 1]["rows"][0][".id"], added["completion"]["ret"]);
    }
}
