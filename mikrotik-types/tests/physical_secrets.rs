// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hardware and legacy credentials must not escape through snapshots or debug output.

use core::fmt::Debug;

use mikrotik_types::api::interface::WirelessSecurityProfile;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::CertificateScepOtp;
use mikrotik_types::api::service::CertificateScepOtpGenerated;
use mikrotik_types::api::service::CertificateScepRa;
use mikrotik_types::api::service::File;
use mikrotik_types::api::service::PppProfile;
use mikrotik_types::api::snmp::SnmpCommunity;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

/// Check both externally visible representations of a credential-bearing row.
fn assert_private<T: DeserializeOwned + Serialize + Debug>(value: serde_json::Value) {
    let row: T = serde_json::from_value(value).unwrap();
    let debug = format!("{row:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("example-secret"));
    assert!(!serde_json::to_string(&row).unwrap().contains("example-secret"));
}

#[test]
fn physical_and_legacy_credentials_are_private() {
    assert_private::<WirelessSecurityProfile>(json!({
        "wpa-pre-shared-key": "example-secret",
        "wpa2-pre-shared-key": "example-secret"
    }));
    assert_private::<SnmpCommunity>(json!({
        "authentication-password": "example-secret",
        "encryption-password": "example-secret"
    }));
    assert_private::<BgpPeer>(json!({"tcp-md5-key": "example-secret"}));
    assert_private::<PppProfile>(json!({"on-up": "example-secret", "on-down": "example-secret"}));
    assert_private::<File>(json!({"contents": "example-secret"}));
    assert_private::<Certificate>(json!({"challenge-password": "example-secret"}));
    assert_private::<CertificateScepRa>(json!({"challenge-password": "example-secret"}));
    assert_private::<CertificateScepOtp>(json!({"password": "example-secret"}));
    assert_private::<CertificateScepOtpGenerated>(json!({"password": "example-secret"}));
}

#[test]
fn wireguard_peer_private_key_never_leaks() {
    use mikrotik_types::api::interface::WireGuardPeer;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=";
    for value in [KEY, "<redacted>", "*****", ""] {
        let row: WireGuardPeer = serde_json::from_value(json!({"private-key": value})).unwrap();
        assert!(!format!("{row:?}").contains(KEY));
        let serialized = serde_json::to_value(&row).unwrap();
        assert!(serialized.get("private-key").is_none());
        assert!(!serialized.to_string().contains(KEY));
    }
    let error = serde_json::from_value::<WireGuardPeer>(json!({"private-key": "invalid-secret"})).unwrap_err();
    assert!(!error.to_string().contains("invalid-secret"));
}
