// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured disabled enrollment agents on both `RouterOS` release families.

use mikrotik_types::Row;
use mikrotik_types::api::service::CertificateScepRa;
use mikrotik_types::deserialize;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    version: String,
    rows: Vec<Row>,
}

#[test]
fn captured_registration_agents_retain_every_public_field_and_hide_challenges() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-scep-ra-configuration.json")).unwrap();
    for capture in captures {
        assert!(["6.49.22", "7.24.5"].contains(&capture.version.as_str()));
        for mut row in capture.rows {
            // A populated challenge must be omitted just like an empty one.
            row.insert("challenge-password".into(), "private-test-challenge".into());
            let value = deserialize::<CertificateScepRa>(&row).unwrap();
            assert_eq!(value.disabled, Some(true));
            assert_eq!(value.on_smart_card, Some(false));
            assert_eq!(value.smart_card_key, Some(false));
            assert_eq!(value.status.as_ref().unwrap().as_str(), "idle");
            assert_eq!(
                value.ra_transaction_lifetime.as_ref().unwrap().as_duration().as_secs(),
                3600
            );
            assert_eq!(value.req_fingerprint.as_deref(), Some(""));
            assert_eq!(value.ca_fingerprint.as_deref(), Some(""));
            assert!(!format!("{value:?}").contains("private-test-challenge"));
            let serialized = serde_json::to_value(value).unwrap();
            for field in row.keys().filter(|field| field.as_str() != "challenge-password") {
                assert!(
                    serialized.get(field).is_some(),
                    "missing {field} on {}",
                    capture.version
                );
            }
            assert!(serialized.get("challenge-password").is_none());
            assert!(!serialized.to_string().contains("private-test-challenge"));
        }
    }
}
