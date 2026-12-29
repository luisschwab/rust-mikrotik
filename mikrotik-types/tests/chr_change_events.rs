// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured listener rows and the distinct sparse removal wire shape.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::events::RemovedRow;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::Interface;
use serde::de::DeserializeOwned;
use serde_json::json;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;
fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unknown listener fields: {ignored:?}");
    typed
}

#[test]
fn both_chr_heads_emit_typed_updates_and_root_listener_removals() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-change-events.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        if capture.command == "/interface/listen" {
            assert_eq!(capture.rows.len(), 3);
            let created = strict::<Interface>(&capture.rows[0]);
            let changed = strict::<Interface>(&capture.rows[1]);
            let removed = strict::<RemovedRow>(&capture.rows[2]);
            assert_eq!(created.comment.as_deref(), Some("audit-created"));
            assert_eq!(changed.comment.as_deref(), Some("audit-changed"));
            assert_eq!(created.id.as_ref(), Some(removed.id()));
            assert_eq!(changed.id.as_ref(), Some(removed.id()));
            assert_eq!(
                serde_json::from_value::<RemovedRow>(serde_json::to_value(&removed).unwrap()).unwrap(),
                removed
            );
        } else {
            assert_eq!(capture.command, "/interface/bridge/listen");
            assert_eq!(capture.rows.len(), 2, "bridge menu omitted removals in the owned probe");
            for row in capture.rows {
                strict::<Bridge>(&row);
            }
        }
    }
    for invalid in [
        json!({".id":"*1",".dead":"false"}),
        json!({".id":"*1",".dead":"invalid"}),
        json!({".dead":"true"}),
        json!({".id":"bad-id",".dead":"true"}),
    ] {
        assert!(serde_json::from_value::<RemovedRow>(invalid).is_err());
    }
}
