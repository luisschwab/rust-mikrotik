// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for service types.

use alloc::string::ToString;
use alloc::vec;

use super::*;
use crate::Row;

#[test]
fn certificate_deserializes_chr_row() {
    let mut row = Row::new();
    row.insert(".id".to_string(), "*1".to_string());
    row.insert("common-name".to_string(), "scenario-api".to_string());
    row.insert("crl".to_string(), "false".to_string());
    row.insert("days-valid".to_string(), "365".to_string());
    row.insert("key-size".to_string(), "2048".to_string());
    row.insert("key-type".to_string(), "rsa".to_string());
    row.insert("key-usage".to_string(), "tls-server".to_string());
    row.insert("name".to_string(), "scenario-api".to_string());
    row.insert("private-key".to_string(), "false".to_string());
    row.insert("trust-store".to_string(), "all".to_string());

    let certificate: Certificate = crate::deserialize(&row).expect("certificate row should decode");

    assert_eq!(certificate.id.as_ref().map(ToString::to_string).as_deref(), Some("*1"));
    assert_eq!(certificate.name.as_deref(), Some("scenario-api"));
    assert_eq!(certificate.key_usage, vec!["tls-server".to_string()]);
    assert_eq!(certificate.key_size.as_deref(), Some("2048"));
    assert_eq!(certificate.days_valid, Some(365));
    assert_eq!(certificate.crl, Some(false));
    assert_eq!(certificate.private_key, Some(false));
    assert_eq!(certificate.trust_store.as_deref(), Some("all"));
}

#[test]
fn certificate_deserializes_ec_curve_key_size() {
    let mut row = Row::new();
    row.insert(".id".to_string(), "*3".to_string());
    row.insert("common-name".to_string(), "cn_zwgtls5KrSfNNi2y".to_string());
    row.insert("crl".to_string(), "false".to_string());
    row.insert("days-valid".to_string(), "3650".to_string());
    row.insert("key-size".to_string(), "prime256v1".to_string());
    row.insert("key-type".to_string(), "ec".to_string());
    row.insert("key-usage".to_string(), "key-cert-sign,crl-sign".to_string());
    row.insert("name".to_string(), "ca.crt_0".to_string());

    let certificate: Certificate = crate::deserialize(&row).expect("certificate row should decode");

    assert_eq!(certificate.key_type.as_deref(), Some("ec"));
    assert_eq!(certificate.key_size.as_deref(), Some("prime256v1"));
    assert_eq!(
        certificate.key_usage,
        vec!["key-cert-sign".to_string(), "crl-sign".to_string()]
    );
}

#[test]
fn ppp_profile_preserves_inherited_policy_values() {
    let row = Row::from([
        ("use-compression".to_string(), "default".to_string()),
        ("use-encryption".to_string(), "default".to_string()),
        ("use-ipv6".to_string(), "yes".to_string()),
        ("use-mpls".to_string(), "default".to_string()),
        ("use-upnp".to_string(), "default".to_string()),
    ]);

    let profile = crate::deserialize::<PppProfile>(&row).expect("PPP profile policies should deserialize");

    assert_eq!(profile.use_compression.as_deref(), Some("default"));
    assert_eq!(profile.use_encryption.as_deref(), Some("default"));
    assert_eq!(profile.use_ipv6.as_deref(), Some("yes"));
    assert_eq!(profile.use_mpls.as_deref(), Some("default"));
    assert_eq!(profile.use_upnp.as_deref(), Some("default"));
}
