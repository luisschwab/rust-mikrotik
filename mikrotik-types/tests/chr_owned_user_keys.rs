// SPDX-License-Identifier: MIT OR Apache-2.0

//! Populated native user-key metadata must consume every v6 and v7 field.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::user::SshKey;
use mikrotik_types::api::user::SshPrivateKey;

#[path = "support/command_row.rs"]
mod capture;
use capture::Capture;

#[test]
fn populated_public_and_private_metadata_consume_all_native_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-owned-user-keys.json")).unwrap();
    assert!(captures.iter().any(|capture| capture.row.contains_key("info")));
    assert!(captures.iter().any(|capture| capture.row.contains_key("RSA")));
    for capture in captures {
        let mut ignored = Vec::new();
        if capture.command == "/user/ssh-keys/private/print" {
            let key: SshPrivateKey =
                deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_owned())).unwrap();
            assert!(key.id.is_some());
            assert!(key.user.unwrap().starts_with("audit-key-"));
            assert_eq!(key.bits, Some(2048));
        } else {
            let key: SshKey = deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_owned())).unwrap();
            assert!(key.id.is_some());
            assert!(key.user.unwrap().starts_with("audit-key-"));
            assert_eq!(key.bits, Some(2048));
        }
        assert!(ignored.is_empty(), "{ignored:?}");
    }
}

#[test]
fn invalid_key_lengths_are_rejected_in_both_metadata_models() {
    for bits in ["-1", "1.5", "many", "4294967296"] {
        let row = Row::from([("bits".into(), bits.into())]);
        assert!(mikrotik_types::deserialize::<SshKey>(&row).is_err());
        assert!(mikrotik_types::deserialize::<SshPrivateKey>(&row).is_err());
    }
}
