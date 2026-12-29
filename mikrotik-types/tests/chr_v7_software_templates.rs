// SPDX-License-Identifier: MIT OR Apache-2.0

//! Configured v7 CHR rows for OSPF templates, DOT1X clients, and NTP keys.

use mikrotik_types::Row;
use mikrotik_types::api::interface::Dot1xClient;
use mikrotik_types::api::routing::RoutingOspfInterfaceTemplate;
use mikrotik_types::api::system::NtpKey;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn configured_ospf_template_decodes_timers_and_state() {
    let template = deserialize::<RoutingOspfInterfaceTemplate>(&row(&[
        (".id", "*1"),
        (".nextid", "*2"),
        ("area", "audit-ospf-area"),
        ("interfaces", "ether2"),
        ("cost", "20"),
        ("dead-interval", "40s"),
        ("hello-interval", "10s"),
        ("instance-id", "0"),
        ("priority", "1"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(template.cost, Some(20));
    assert!(template.next_id.is_some());
    assert!(template.dead_interval.is_some());
    assert_eq!(template.disabled, Some(true));
    assert!(deserialize::<RoutingOspfInterfaceTemplate>(&row(&[("cost", "NaN")])).is_err());
}

#[test]
fn dot1x_client_and_ntp_key_hide_authentication_values() {
    let client = deserialize::<Dot1xClient>(&row(&[
        (".id", "*1"),
        ("interface", "ether2"),
        ("identity", "audit-client"),
        ("password", "private-password"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(client.identity.as_deref(), Some("audit-client"));
    assert!(!format!("{client:?}").contains("private-password"));
    assert!(!serde_json::to_string(&client).unwrap().contains("private-password"));
    assert!(deserialize::<Dot1xClient>(&row(&[("disabled", "maybe")])).is_err());

    let key = deserialize::<NtpKey>(&row(&[(".id", "*1"), ("key-id", "90"), ("key-val", "private-key")])).unwrap();
    assert_eq!(key.key_id, Some(90));
    assert!(!format!("{key:?}").contains("private-key"));
    assert!(!serde_json::to_string(&key).unwrap().contains("private-key"));
    assert!(deserialize::<NtpKey>(&row(&[("key-id", "NaN")])).is_err());
}
