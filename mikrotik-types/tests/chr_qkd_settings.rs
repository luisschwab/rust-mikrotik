// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native disabled QKD settings expose bit sizes and key counters as unsigned values.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::IpIpsecKeyQkd;
use mikrotik_types::api::ip::QkdCachedKey;
use mikrotik_types::api::ip::QkdKeysReply;
use mikrotik_types::api::ip::QkdStatus;
use mikrotik_types::primitives::CertificateReference;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

#[test]
fn native_settings_transitions_and_reset_consume_every_field() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-qkd-settings.json")).unwrap();
    assert_eq!(captures.len(), 7);
    for capture in &captures {
        assert_eq!(capture.router_os_version, "7.21.4");
        assert_eq!(capture.command, "/ip/ipsec/key/qkd/print");
        assert_eq!(capture.rows.len(), 1);
        let row = &capture.rows[0];
        let mut ignored = Vec::new();
        let value: IpIpsecKeyQkd = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty());
        assert_eq!(value.enabled, Some(false));
        assert_eq!(value.cache_size, Some(row["cache-size"].parse().unwrap()));
        assert_eq!(value.key_size, Some(row["key-size"].parse().unwrap()));
        assert_eq!(value.cache_state, Some(0));
        assert_eq!(value.total_keys_received, Some(0));
        assert_eq!(value.certificate, Some(CertificateReference::Unassigned));
    }
    assert_ne!(captures[0].rows, captures[5].rows);
    assert_eq!(captures[0].rows, captures[6].rows);
    for field in ["cache-size", "cache-state", "key-size", "total-keys-received"] {
        for invalid in ["-1", "1.5", "many", "18446744073709551616"] {
            let mut row = captures[0].rows[0].clone();
            row.insert(field.into(), invalid.into());
            assert!(mikrotik_types::deserialize::<IpIpsecKeyQkd>(&row).is_err());
        }
    }
}

#[test]
fn native_key_delivery_rows_decode_without_exposing_material() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-qkd-key-delivery.json")).unwrap();
    assert_eq!(captures.len(), 5);
    for capture in captures {
        let mut row = capture.rows[0].clone();
        let mut ignored = Vec::new();
        match capture.command.as_str() {
            "/ip/ipsec/key/qkd/get-status" => {
                let value: QkdStatus = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert_eq!(value.key_size, Some(2048));
                assert_eq!(value.stored_key_count, Some(128));
                assert_eq!(value.max_key_per_request, Some(16));
                assert_eq!(value.max_sae_id_count, Some(4));
            }
            "/ip/ipsec/key/qkd/get-key" | "/ip/ipsec/key/qkd/get-key-with-ids" => {
                // The native fixture retains grammar and IDs only. Substitute an
                // explicitly owned value to test inner decoding and public privacy.
                let material = "A5".repeat(32);
                let keys = row["keys"].replace("<redacted>", &material);
                row.insert("keys".into(), keys);
                let value: QkdKeysReply =
                    deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                let keys = value.keys.as_ref().unwrap().decode_keys().unwrap();
                assert_eq!(keys.len(), 2);
                for (index, key) in keys.iter().enumerate() {
                    assert_eq!(key.id, format!("00000000-0000-4000-8000-{:012x}", index + 1));
                    assert_eq!(key.key.expose_secret(), material);
                    assert!(!format!("{key:?}").contains(&material));
                    assert!(serde_json::to_value(key).unwrap().get("key").is_none());
                }
                assert!(!format!("{value:?}").contains(&material));
                assert!(serde_json::to_value(&value).unwrap().get("keys").is_none());
            }
            "/ip/ipsec/key/qkd/get-key-cached" => {
                let material = "A5".repeat(32);
                row.insert("key".into(), material.clone());
                let value: QkdCachedKey =
                    deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert_eq!(value.key_id.as_deref(), Some("00000000-0000-4000-8000-000000000003"));
                assert!(!format!("{value:?}").contains(&material));
                assert!(serde_json::to_value(value).unwrap().get("key").is_none());
            }
            "/ip/ipsec/key/qkd/print" => {
                let value: IpIpsecKeyQkd =
                    deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert_eq!(value.enabled, Some(true));
                assert_eq!(value.total_keys_received, Some(1));
            }
            _ => panic!("unexpected native key-delivery command"),
        }
        assert!(ignored.is_empty());
    }
}

#[test]
fn malformed_key_batches_return_value_free_errors() {
    let id = "00000000-0000-4000-8000-000000000001";
    for wire in [
        String::new(),
        format!("{id}: owned-private-invalid-material"),
        format!("{id}: A"),
        format!("{id}: AA,{id}: BB"),
        format!("{id}: AA,"),
        "not-a-protocol-uuid: AABB".into(),
        format!("{id}: AABB: CCDD"),
    ] {
        let row = Row::from([("keys".into(), wire)]);
        let reply: QkdKeysReply = mikrotik_types::deserialize(&row).unwrap();
        let error = reply.keys.unwrap().decode_keys().unwrap_err();
        assert_eq!(error.to_string(), "invalid QKD key batch");
        assert!(!format!("{error:?}").contains("owned-private-invalid-material"));
    }
}

#[test]
fn active_reset_restores_configuration_and_preserves_the_cumulative_key_counter() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-qkd-active-reset.json")).unwrap();
    assert_eq!(captures.len(), 2);
    let before: IpIpsecKeyQkd = mikrotik_types::deserialize(&captures[0].rows[0]).unwrap();
    let after: IpIpsecKeyQkd = mikrotik_types::deserialize(&captures[1].rows[0]).unwrap();
    assert_eq!(before.enabled, Some(true));
    assert_eq!(after.enabled, Some(false));
    assert_eq!(before.key_size, Some(256));
    assert_eq!(after.key_size, Some(128));
    assert_eq!(after.cache_state, Some(0));
    assert_eq!(after.total_keys_received, Some(1));
    assert_eq!(after.total_keys_received, before.total_keys_received);
    assert_eq!(after.certificate, Some(CertificateReference::Unassigned));
    assert_eq!(after.address.as_deref(), Some(""));
    assert_eq!(after.kme_id.as_deref(), Some(""));
    assert_eq!(after.peer_sae_id.as_deref(), Some(""));
}

#[test]
fn certificate_selection_distinguishes_both_native_empty_states_from_named_certificates() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-qkd-certificate-selections.json")).unwrap();
    assert_eq!(captures.len(), 3);
    let values: Vec<IpIpsecKeyQkd> = captures
        .iter()
        .map(|capture| mikrotik_types::deserialize(&capture.rows[0]).unwrap())
        .collect();
    assert_eq!(values[0].certificate, Some(CertificateReference::Unassigned));
    assert_eq!(values[1].certificate, Some(CertificateReference::None));
    assert!(matches!(values[2].certificate, Some(CertificateReference::Named(_))));
    for (capture, value) in captures.iter().zip(values) {
        let certificate = value.certificate.unwrap();
        assert_eq!(certificate.to_string(), capture.rows[0]["certificate"]);
        assert_eq!(
            serde_json::to_value(certificate).unwrap(),
            capture.rows[0]["certificate"]
        );
    }
    assert!(IpIpsecKeyQkd::default().certificate.is_none());
}
