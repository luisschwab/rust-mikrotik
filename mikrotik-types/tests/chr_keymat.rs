// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native provider fields retain algorithm domains and keep private input out of snapshots.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::system::SystemKeymatProvider;
use mikrotik_types::primitives::HkdfHash;
use mikrotik_types::primitives::KeymatProviderKind;

#[test]
fn native_default_provider_decodes_algorithms_and_numeric_sizes() {
    let capture: serde_json::Value = serde_json::from_str(include_str!("fixtures/chr-keymat-default.json")).unwrap();
    let row: Row = serde_json::from_value(capture["row"].clone()).unwrap();
    let mut ignored = Vec::new();
    let provider: SystemKeymatProvider =
        deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty());
    assert_eq!(provider.row_type, Some(KeymatProviderKind::Qkd));
    assert_eq!(provider.hkdf_hash, Some(HkdfHash::Sha256));
    assert_eq!(provider.key_size, Some(0));
    assert_eq!(provider.qkd_cache_size, Some(0));
    for (field, invalid) in [("type", "other"), ("hkdf-hash", "sha1"), ("key-size", "-1")] {
        let mut invalid_row = row.clone();
        invalid_row.insert(field.into(), invalid.into());
        assert!(deserialize_with_ignored::<SystemKeymatProvider, _>(&invalid_row, |_| {}).is_err());
    }
}

#[test]
fn private_hkdf_input_is_neither_debugged_nor_serialized() {
    let private = "audit-private-input-for-redaction";
    let provider: SystemKeymatProvider = serde_json::from_value(serde_json::json!({"hkdf-secret": private})).unwrap();
    assert!(!format!("{provider:?}").contains(private));
    assert!(serde_json::to_value(provider).unwrap().get("hkdf-secret").is_none());
}

#[test]
fn native_hkdf_transitions_keep_provider_identity_and_algorithm_domains() {
    let captures: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("fixtures/chr-keymat-owned.json")).unwrap();
    let mut saw_enabled = false;
    let mut saw_sha512 = false;
    for capture in captures {
        let row: Row = serde_json::from_value(capture["row"].clone()).unwrap();
        let mut ignored = Vec::new();
        let provider: SystemKeymatProvider =
            deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty());
        assert!(provider.id.is_some());
        assert_eq!(provider.row_type, Some(KeymatProviderKind::Hkdf));
        assert!(matches!(provider.key_size, Some(128 | 256)));
        assert_eq!(provider.qkd_cache_size, Some(2));
        saw_enabled |= provider.disabled == Some(false);
        saw_sha512 |= provider.hkdf_hash == Some(HkdfHash::Sha512);
    }
    assert!(saw_enabled && saw_sha512);
}

#[test]
fn configured_qkd_provider_exposes_typed_cache_and_delivery_counters() {
    let capture: serde_json::Value = serde_json::from_str(include_str!("fixtures/chr-keymat-qkd.json")).unwrap();
    let row: Row = serde_json::from_value(capture["row"].clone()).unwrap();
    let mut ignored = Vec::new();
    let provider: SystemKeymatProvider =
        deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty());
    assert_eq!(provider.row_type, Some(KeymatProviderKind::Qkd));
    assert_eq!(provider.qkd_cache_size, Some(2));
    assert_eq!(provider.qkd_cache_state, Some(0));
    assert_eq!(provider.qkd_total_keys_received, Some(0));
    assert_eq!(provider.key_size, Some(256));
}
