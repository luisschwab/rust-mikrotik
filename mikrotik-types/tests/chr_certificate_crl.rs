// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict fixtures captured from owned v6 and v7 software guests.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::service::CertificateCrl;
use mikrotik_types::api::service::CertificateRequestProgress;
use mikrotik_types::primitives::CertificateReference;
use mikrotik_types::primitives::CertificateRevokedCount;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    rows: Vec<Row>,
}

#[test]
fn captured_undownloaded_lists_preserve_unknown_counts_and_invalid_state() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-certificate-crl.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        let mut ignored = Vec::new();
        let row: CertificateCrl =
            deserialize_with_ignored(&capture.rows[0], |key| ignored.push(key.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
        assert_eq!(row.id.as_ref().unwrap().to_string(), "*1");
        assert_eq!(row.cert, Some(CertificateReference::None));
        assert_eq!(row.invalid, Some(true));
        assert_eq!(row.dynamic, Some(false));
        assert_eq!(row.revoked, Some(CertificateRevokedCount::Unknown));
        assert_eq!(
            row.trust_store.as_deref(),
            if capture.router_os_version.starts_with("7.") {
                Some("all")
            } else {
                None
            }
        );
    }
}

#[test]
fn unknown_revocation_counts_differ_from_zero_and_omitted_fields() {
    for (wire, count) in [
        ("unknown", CertificateRevokedCount::Unknown),
        ("0", CertificateRevokedCount::Count(0)),
        ("4294967296", CertificateRevokedCount::Count(4_294_967_296)),
    ] {
        let row: CertificateCrl = serde_json::from_value(json!({"revoked":wire})).unwrap();
        assert_eq!(row.revoked, Some(count));
        assert_eq!(serde_json::to_value(count).unwrap(), json!(wire));
    }
    let absent: CertificateCrl = serde_json::from_value(json!({})).unwrap();
    assert_eq!(absent.revoked, None);
    for (field, value) in [
        (".id", "not-an-id"),
        ("revoked", "-1"),
        ("revoked", "18446744073709551616"),
        ("revoked", "invalid"),
        ("dynamic", "invalid"),
        ("invalid", "invalid"),
        ("expired", "invalid"),
        ("num", "-1"),
        ("last-update", "invalid"),
        ("next-update", "invalid"),
    ] {
        assert!(
            serde_json::from_value::<CertificateCrl>(json!({field:value})).is_err(),
            "{field}"
        );
    }
}

#[test]
fn captured_csr_progress_consumes_every_field_and_reaches_completion() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-certificate-request-progress.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        let mut completed = 0;
        for (index, raw) in capture.rows.iter().enumerate() {
            let mut ignored = Vec::new();
            let row: CertificateRequestProgress =
                deserialize_with_ignored(raw, |key| ignored.push(key.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
            assert_eq!(row.section, Some(u32::try_from(index).unwrap()));
            if row.progress.as_deref() == Some("done") {
                completed += 1;
            }
        }
        assert_eq!(completed, 1);
    }
    assert!(serde_json::from_value::<CertificateRequestProgress>(json!({".section":"-1"})).is_err());
}
