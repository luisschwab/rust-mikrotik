// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regressions from configured `MACsec` and GMP rows on v7 CHR.

use mikrotik_types::Row;
use mikrotik_types::api::interface::MacsecInterface;
use mikrotik_types::api::routing::RoutingGmp;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn macsec_row_decodes_counters_without_exposing_keys() {
    let macsec = deserialize::<MacsecInterface>(&row(&[
        (".id", "*1"),
        ("name", "audit-macsec"),
        ("interface", "ether2"),
        ("profile", "audit-macsec-profile"),
        ("cak", "private-cak"),
        ("ckn", "private-ckn"),
        ("mtu", "1468"),
        ("disabled", "true"),
        ("rx-sa-ok", "42,0,0,0"),
        ("tx-sc-encrypted-byte", "128"),
    ]))
    .unwrap();
    assert_eq!(macsec.rx_sa_ok.unwrap().slots(), [42, 0, 0, 0]);
    assert_eq!(macsec.tx_sc_encrypted_byte, Some(128));
    assert_eq!(macsec.disabled, Some(true));
    assert!(!format!("{macsec:?}").contains("private-cak"));
    assert!(!format!("{macsec:?}").contains("private-ckn"));
    let serialized = serde_json::to_string(&macsec).unwrap();
    assert!(!serialized.contains("private-cak"));
    assert!(!serialized.contains("private-ckn"));
    assert!(deserialize::<MacsecInterface>(&row(&[("rx-sa-ok", "NaN,0,0,0")])).is_err());
    assert!(deserialize::<MacsecInterface>(&row(&[("rx-sa-ok", "1,2,3")])).is_err());
}

#[test]
fn gmp_row_decodes_configured_groups() {
    let gmp = deserialize::<RoutingGmp>(&row(&[
        (".id", "*1"),
        ("interfaces", "ether1"),
        ("groups", "229.1.1.1"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(gmp.groups.as_deref(), Some("229.1.1.1"));
    assert_eq!(gmp.disabled, Some(true));
    assert!(deserialize::<RoutingGmp>(&row(&[("disabled", "maybe")])).is_err());
}
