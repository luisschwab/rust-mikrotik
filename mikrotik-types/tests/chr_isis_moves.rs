// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured IS-IS ordering metadata before a move, after it, and after restoration.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    state: String,
    rows: Vec<Row>,
}

#[test]
fn isis_creation_order_is_distinct_from_the_typed_move_successor() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-isis-moves.json")).unwrap();
    assert_eq!(captures.len(), 3);
    for capture in captures {
        assert_eq!(capture.router_os_version, "7.24.5");
        let mut rows = Vec::new();
        for raw in capture.rows {
            let mut ignored = Vec::new();
            let row: RoutingIsisInterfaceTemplate =
                deserialize_with_ignored(&raw, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unmodeled move fields: {ignored:?}");
            rows.push(row);
        }
        assert_eq!(rows[0].comment.as_deref(), Some("audit-first"));
        assert_eq!(rows[1].comment.as_deref(), Some("audit-second"));
        match capture.state.as_str() {
            "before" => assert!(rows[1].next_id.is_none()),
            "after" => assert_eq!(rows[1].next_id, rows[0].id),
            "restored" => assert_eq!(rows[1].next_id, Some("*FFFFFFFF".parse().unwrap())),
            other => panic!("unknown captured state {other}"),
        }
    }
}
