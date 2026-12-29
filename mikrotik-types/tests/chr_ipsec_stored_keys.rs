// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native stored key metadata consumes every field and never publishes secret material.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::IpsecPskKey;
use mikrotik_types::api::ip::IpsecRsaKey;
use serde::de::DeserializeOwned;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled native fields: {ignored:?}");
    value
}

#[test]
fn native_key_metadata_distinguishes_row_ids_protocol_ids_and_presence_flags() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-ipsec-stored-keys.json")).unwrap();
    assert_eq!(captures.len(), 3);
    for capture in captures {
        assert!(["6.49.20", "7.24.5"].contains(&capture.router_os_version.as_str()));
        let row = &capture.rows[0];
        match capture.command.as_str() {
            "/ip/ipsec/key/rsa/print" | "/ip/ipsec/key/print" => {
                for row in &capture.rows {
                    let value: IpsecRsaKey = strict(row);
                    assert_eq!(value.has_private_key, Some(row["private-key"] == "true"));
                    assert_eq!(value.rsa, Some(true));
                    assert_eq!(value.key_size, Some(2048));
                }
                let value: IpsecRsaKey = strict(row);
                assert_eq!(value.has_private_key, Some(true));
                assert_eq!(value.rsa, Some(true));
                assert_eq!(value.key_size, Some(2048));
                let mut invalid = row.clone();
                invalid.insert("private-key".into(), "private-material".into());
                assert!(mikrotik_types::deserialize::<IpsecRsaKey>(&invalid).is_err());
            }
            "/ip/ipsec/key/psk/print" => {
                // The committed capture proves field names only; this owned value tests privacy.
                let mut row = row.clone();
                row.insert("key".into(), "A5".repeat(128));
                let value: IpsecPskKey = strict(&row);
                assert_eq!(value.row_id.as_ref().map(ToString::to_string).as_deref(), Some("*1"));
                assert_eq!(value.id.as_deref(), Some("audit-owned-psk-identifier-1"));
                assert_eq!(value.peer.as_deref(), Some("audit-key-peer"));
                let public = serde_json::to_value(&value).unwrap();
                assert!(public.get("key").is_none());
                assert!(!format!("{value:?}").contains(&"A5".repeat(128)));
            }
            _ => panic!("unexpected native command"),
        }
    }
}
