// SPDX-License-Identifier: MIT OR Apache-2.0

//! Certificate mutation results captured from owned v6 and v7 guests.

use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::CertificateImportResult;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    rows: Vec<Row>,
}

#[test]
fn captured_revocations_decode_every_returned_field_on_both_major_versions() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-certificate-revoked.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        let mut revoked = 0;
        for row in &capture.rows {
            let mut ignored = Vec::new();
            let certificate: Certificate = deserialize_with_ignored(row, |key| ignored.push(key.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
            if certificate.name.as_deref() == Some("audit-signed") {
                assert_eq!(certificate.revoked, Some(true));
                assert_eq!(certificate.private_key, Some(true));
                assert_eq!(certificate.ca.as_deref(), Some("audit-ca-signed"));
                revoked += 1;
            }
        }
        assert_eq!(revoked, 1);
    }
}

#[test]
fn captured_first_and_duplicate_imports_decode_every_summary_counter() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-certificate-import.json")).unwrap();
    assert_eq!(captures.len(), 4);
    let mut states = BTreeSet::new();
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        assert_eq!(capture.rows.len(), 1);
        let mut ignored = Vec::new();
        let result: CertificateImportResult =
            deserialize_with_ignored(&capture.rows[0], |key| ignored.push(key.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
        let imported = result.certificates_imported.unwrap();
        assert!(matches!(imported, 0 | 1));
        states.insert((capture.router_os_version.clone(), imported));
        assert_eq!(result.private_keys_imported, Some(0));
        let expected_files = u32::from(capture.router_os_version == "6.49.22" && imported == 1);
        assert_eq!(result.files_imported, Some(expected_files));
        assert_eq!(result.decryption_failures, Some(0));
        assert_eq!(result.keys_with_no_certificate, Some(0));
    }
    assert_eq!(
        states,
        BTreeSet::from([
            ("6.49.22".to_owned(), 0),
            ("6.49.22".to_owned(), 1),
            ("7.24.5".to_owned(), 0),
            ("7.24.5".to_owned(), 1),
        ])
    );
}

#[test]
fn import_counters_reject_negative_nonnumeric_and_overflow_values() {
    for field in [
        "certificates-imported",
        "private-keys-imported",
        "files-imported",
        "decryption-failures",
        "keys-with-no-certificate",
    ] {
        for value in ["-1", "bad-count", "4294967296"] {
            assert!(
                serde_json::from_value::<CertificateImportResult>(json!({field:value})).is_err(),
                "{field}"
            );
        }
    }
}
