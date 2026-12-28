// SPDX-License-Identifier: MIT OR Apache-2.0

//! SCEP configuration replies captured from owned v6 and v7 CHR guests.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::CertificateScepRa;
use mikrotik_types::api::service::CertificateScepRequest;
use mikrotik_types::api::service::CertificateScepServer;
use mikrotik_types::primitives::CertificateName;
use mikrotik_types::primitives::CertificateReference;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    rows: Vec<Row>,
}

#[test]
fn captured_scep_servers_decode_every_returned_field_on_both_major_versions() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-scep-server.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        assert_eq!(capture.rows.len(), 1);
        let mut ignored = Vec::new();
        let server: CertificateScepServer =
            deserialize_with_ignored(&capture.rows[0], |key| ignored.push(key.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
        assert_eq!(server.id.unwrap().to_string(), "*1");
        assert_eq!(server.ca_cert.unwrap().as_str(), "audit-scep-ca-signed");
        assert_eq!(server.next_ca_cert, Some(CertificateReference::None));
        assert_eq!(server.days_valid, Some(7));
        assert_eq!(server.request_lifetime.unwrap().as_duration(), Duration::from_secs(900));
        assert_eq!(server.path.as_deref(), Some("/scep/audit"));
        assert_eq!(server.disabled, Some(true));
    }
}

#[test]
fn missing_fields_explicit_none_and_case_preserving_names_are_distinct() {
    let missing: CertificateScepServer = serde_json::from_value(json!({})).unwrap();
    assert_eq!(missing.next_ca_cert, None);
    let explicit: CertificateScepServer = serde_json::from_value(json!({"next-ca-cert":"none"})).unwrap();
    assert_eq!(explicit.next_ca_cert, Some(CertificateReference::None));
    let named: CertificateScepServer = serde_json::from_value(json!({"next-ca-cert":"NextCA"})).unwrap();
    assert_eq!(named.next_ca_cert.unwrap().as_str(), "NextCA");
    assert_eq!(serde_json::to_value(CertificateReference::None).unwrap(), json!("none"));
    let name: CertificateName = "CaseSensitiveCA".parse().unwrap();
    assert_eq!(name.to_string(), "CaseSensitiveCA");
    assert_eq!(serde_json::to_value(&name).unwrap(), json!("CaseSensitiveCA"));
    assert!("".parse::<CertificateName>().is_err());
}

#[test]
fn malformed_scep_scalar_values_are_rejected() {
    for (field, value) in [
        (".id", "bad-id"),
        ("ca-cert", ""),
        ("next-ca-cert", ""),
        ("days-valid", "-1"),
        ("days-valid", "not-days"),
        ("request-lifetime", "not-time"),
        ("disabled", "not-boolean"),
    ] {
        assert!(
            serde_json::from_value::<CertificateScepServer>(json!({field:value})).is_err(),
            "{field}"
        );
    }
}

/// Captured public metadata and redacted challenge text from local enrollment.
#[derive(Deserialize)]
struct EnrollmentCapture {
    router_os_version: String,
    command: String,
    rows: Vec<Row>,
}

#[test]
fn captured_enrollment_and_requests_decode_all_fields_without_publishing_challenges() {
    let captures: Vec<EnrollmentCapture> =
        serde_json::from_str(include_str!("fixtures/chr-scep-enrollment.json")).unwrap();
    let mut pending = 0;
    let mut challenged = 0;
    let mut granted = 0;
    let mut issued = 0;
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        for row in &capture.rows {
            let mut ignored = Vec::new();
            match capture.command.as_str() {
                "/certificate/print" => {
                    let certificate: Certificate =
                        deserialize_with_ignored(row, |key| ignored.push(key.to_owned())).unwrap();
                    issued += usize::from(certificate.issued == Some(true));
                    if certificate.challenge_password.is_some() {
                        challenged += 1;
                        assert!(
                            serde_json::to_value(&certificate)
                                .unwrap()
                                .get("challenge-password")
                                .is_none()
                        );
                    }
                }
                "/certificate/scep-server/requests/print" => {
                    let request: CertificateScepRequest =
                        deserialize_with_ignored(row, |key| ignored.push(key.to_owned())).unwrap();
                    match request.status.unwrap().as_str() {
                        "pending" => pending += 1,
                        "granted" => granted += 1,
                        other => panic!("unexpected captured status {other}"),
                    }
                    assert!(request.created.is_some());
                }
                other => panic!("unexpected captured command {other}"),
            }
            assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
        }
    }
    assert_eq!(pending, 6);
    assert_eq!(granted, 4);
    assert_eq!(issued, 3);
    assert_eq!(challenged, 8);
}

#[test]
fn requests_validate_structured_scalars_and_preserve_open_status_text() {
    let missing: CertificateScepRequest = serde_json::from_value(json!({})).unwrap();
    assert_eq!(missing.status, None);
    for status in ["pending", "granted", "future-state-with-details", ""] {
        let request: CertificateScepRequest = serde_json::from_value(json!({"status":status})).unwrap();
        assert_eq!(request.status.unwrap().as_str(), status);
    }
    for (field, value) in [(".id", "invalid"), ("authority", ""), ("created", "not-a-date")] {
        assert!(
            serde_json::from_value::<CertificateScepRequest>(json!({field:value})).is_err(),
            "{field}"
        );
    }
}

#[test]
fn captured_registration_agents_decode_every_field_on_both_major_versions() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-scep-ra.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        assert_eq!(capture.rows.len(), 1);
        let mut ignored = Vec::new();
        let agent: CertificateScepRa =
            deserialize_with_ignored(&capture.rows[0], |key| ignored.push(key.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
        assert_eq!(agent.id.unwrap().to_string(), "*10000000");
        assert_eq!(agent.name.unwrap().as_str(), "audit-scep-ra");
        assert_eq!(agent.template.unwrap().as_str(), "audit-scep-ra-template");
        assert_eq!(
            agent.ra_transaction_lifetime.unwrap().as_duration(),
            Duration::from_secs(3600)
        );
        assert_eq!(agent.disabled, Some(true));
        assert_eq!(agent.on_smart_card, Some(false));
        assert_eq!(agent.smart_card_key, Some(false));
        assert_eq!(agent.status.unwrap().as_str(), "idle");
        assert_eq!(agent.fingerprint_algorithm.as_deref(), Some("sha256"));
    }
}

#[test]
fn registration_agents_reject_invalid_structured_scalars() {
    for (field, value) in [
        (".id", "bad-id"),
        ("name", ""),
        ("template", ""),
        ("ra-transaction-lifetime", "bad-duration"),
        ("disabled", "bad-boolean"),
        ("on-smart-card", "bad-boolean"),
        ("smart-card-key", "bad-boolean"),
    ] {
        assert!(
            serde_json::from_value::<CertificateScepRa>(json!({field:value})).is_err(),
            "{field}"
        );
    }
}
