// SPDX-License-Identifier: MIT OR Apache-2.0

//! Mutually exclusive community expression modes and private NTP keys from an owned CHR.

use mikrotik_types::Row;
use mikrotik_types::api::routing::RoutingCommunityList;
use mikrotik_types::api::routing::RoutingExtendedCommunityList;
use mikrotik_types::api::routing::RoutingLargeCommunityList;
use mikrotik_types::api::system::NtpKey;
use mikrotik_types::deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

fn checked<T: DeserializeOwned + Serialize>(row: &Row) -> T {
    let typed = deserialize::<T>(row).unwrap();
    let serialized = serde_json::to_value(&typed).unwrap();
    for field in row.keys() {
        if field == "key-val" {
            assert!(serialized.get(field).is_none());
        } else {
            assert!(serialized.get(field).is_some(), "unmodeled captured field {field}");
        }
    }
    let roundtrip: T = serde_json::from_value(serialized).unwrap();
    assert_eq!(
        serde_json::to_value(&typed).unwrap(),
        serde_json::to_value(roundtrip).unwrap()
    );
    typed
}

#[test]
fn captured_community_modes_and_ntp_keys_decode_without_unmodeled_fields() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-community-regexp-fields.json")).unwrap();
    assert_eq!(captures.len(), 7);
    for capture in captures {
        assert_eq!(capture.version, "7.24.5");
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/filter/community-list/print" => {
                    let typed = checked::<RoutingCommunityList>(&row);
                    assert_eq!(typed.communities.as_ref(), row.get("communities"));
                    assert_eq!(typed.regexp.as_ref(), row.get("regexp"));
                }
                "/routing/filter/community-large-list/print" => {
                    let typed = checked::<RoutingLargeCommunityList>(&row);
                    assert_eq!(typed.communities.as_ref(), row.get("communities"));
                    assert_eq!(typed.regexp.as_ref(), row.get("regexp"));
                }
                "/routing/filter/community-ext-list/print" => {
                    let typed = checked::<RoutingExtendedCommunityList>(&row);
                    assert_eq!(typed.communities.as_ref(), row.get("communities"));
                    assert_eq!(typed.regexp.as_ref(), row.get("regexp"));
                }
                "/system/ntp/key/print" => {
                    let typed = checked::<NtpKey>(&row);
                    assert_eq!(typed.key_id, Some(4300));
                    assert!(typed.key_val.is_some());
                    assert!(!format!("{typed:?}").contains(&row["key-val"]));
                }
                command => panic!("unexpected capture {command}"),
            }
        }
    }
}
