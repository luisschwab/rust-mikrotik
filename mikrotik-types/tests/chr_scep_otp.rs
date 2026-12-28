// SPDX-License-Identifier: MIT OR Apache-2.0

//! Redacted one-time-password rows captured from owned v6 and v7 guests.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::service::CertificateScepOtp;
use mikrotik_types::api::service::CertificateScepOtpGenerated;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    rows: Vec<Row>,
}

#[test]
fn captured_unused_otp_rows_decode_every_field_and_hide_passwords() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-scep-otp.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        let mut ignored = Vec::new();
        let row: CertificateScepOtp =
            deserialize_with_ignored(&capture.rows[0], |key| ignored.push(key.to_owned())).unwrap();
        assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
        assert_eq!(row.id.as_ref().unwrap().to_string(), "*1");
        assert_eq!(row.expires.as_ref().unwrap().as_duration(), Duration::from_secs(300));
        assert_eq!(row.expired, Some(false));
        assert_eq!(row.used, Some(false));
        assert!(row.password.is_some());
        assert!(serde_json::to_value(&row).unwrap().get("password").is_none());
    }
}

#[test]
fn generated_passwords_and_malformed_otp_scalars_are_handled_explicitly() {
    let generated: CertificateScepOtpGenerated =
        serde_json::from_value(json!({"password":"generated-test-password"})).unwrap();
    assert!(!format!("{generated:?}").contains("generated-test-password"));
    assert_eq!(serde_json::to_value(&generated).unwrap(), json!({}));
    for (field, value) in [
        (".id", "bad-id"),
        ("expires", "bad-duration"),
        ("expired", "bad-bool"),
        ("used", "bad-bool"),
    ] {
        assert!(
            serde_json::from_value::<CertificateScepOtp>(json!({field:value})).is_err(),
            "{field}"
        );
    }
    let missing: CertificateScepOtp = serde_json::from_value(json!({})).unwrap();
    assert_eq!(missing.used, None);
    let zero: CertificateScepOtp = serde_json::from_value(json!({"expires":"0s"})).unwrap();
    assert_eq!(zero.expires.unwrap().as_duration(), Duration::ZERO);
}
