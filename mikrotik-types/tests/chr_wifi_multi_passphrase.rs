// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wi-Fi private pre-shared keys are decoded without leaking their values.

use mikrotik_types::Row;
use mikrotik_types::api::interface::WifiMultiPassphrase;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn wifi_multi_passphrase_decodes_state_and_redacts_secret() {
    let passphrase = deserialize::<WifiMultiPassphrase>(&row(&[
        (".id", "*1"),
        ("group", "audit-ppsks"),
        ("passphrase", "example-secret"),
        ("vlan-id", "4090"),
        ("isolation", "true"),
        ("expired", "false"),
        ("disabled", "true"),
        ("comment", "audit-ppsk"),
    ]))
    .unwrap();
    assert_eq!(passphrase.vlan_id, Some(4090));
    assert_eq!(passphrase.isolation, Some(true));
    assert!(!format!("{passphrase:?}").contains("example-secret"));
    assert!(!serde_json::to_string(&passphrase).unwrap().contains("example-secret"));
    assert!(deserialize::<WifiMultiPassphrase>(&row(&[("vlan-id", "invalid")])).is_err());
}
