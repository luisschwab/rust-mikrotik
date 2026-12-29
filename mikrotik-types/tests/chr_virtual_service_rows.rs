// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode configured virtual-interface and service rows observed on CHR.

use mikrotik_types::Row;
use mikrotik_types::api::interface::Interface;
use mikrotik_types::api::interface::MeshInterface;
use mikrotik_types::api::interface::PppoeClientInterface;
use mikrotik_types::api::ip::ProxyDirectRule;
use mikrotik_types::api::ip::SocksUser;
use mikrotik_types::api::service::PppL2tpSecret;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::IpPrefix;
use mikrotik_types::primitives::interface::Mtu;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn virtual_interface_and_proxy_values_decode() {
    let mesh = deserialize::<MeshInterface>(&row(&[
        (".id", "*1"),
        ("name", "audit-mesh"),
        ("admin-mac", "02:00:00:00:40:90"),
        ("mtu", "1500"),
        ("hwmp-default-hoplimit", "32"),
        ("running", "false"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(mesh.mtu, Some(1500));
    assert_eq!(mesh.hwmp_default_hoplimit, Some(32));
    assert_eq!(mesh.running, Some(false));
    assert!(deserialize::<MeshInterface>(&row(&[("hwmp-default-hoplimit", "NaN")])).is_err());
    let aggregate = deserialize::<Interface>(&row(&[("name", "audit-mesh"), ("inactive", "true")])).unwrap();
    assert_eq!(aggregate.inactive, Some(true));
    assert!(deserialize::<Interface>(&row(&[("inactive", "unknown")])).is_err());

    let proxy = deserialize::<ProxyDirectRule>(&row(&[
        ("dst-host", "*.audit.invalid"),
        ("action", "allow"),
        ("hits", "0"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(proxy.hits, Some(0));
    assert!(deserialize::<ProxyDirectRule>(&row(&[("hits", "NaN")])).is_err());
}

#[test]
fn virtual_service_passwords_and_secrets_are_redacted() {
    let pppoe = deserialize::<PppoeClientInterface>(&row(&[
        ("name", "audit-pppoe-client"),
        ("interface", "audit-vlan"),
        ("user", "audit-client"),
        ("password", "private-pppoe-marker"),
        ("max-mru", "auto"),
        ("max-mtu", "1492"),
        ("mrru", "disabled"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(pppoe.max_mru, Some(Mtu::Auto));
    assert_eq!(pppoe.max_mtu, Some(Mtu::Bytes(1492)));
    assert!(pppoe.password.is_some());
    assert!(!format!("{pppoe:?}").contains("private-pppoe-marker"));
    assert!(!serde_json::to_string(&pppoe).unwrap().contains("private-pppoe-marker"));

    let socks = deserialize::<SocksUser>(&row(&[
        ("name", "audit-socks-user"),
        ("password", "private-socks-marker"),
        ("only-one", "false"),
    ]))
    .unwrap();
    assert_eq!(socks.only_one, Some(false));
    assert!(socks.password.is_some());
    assert!(!format!("{socks:?}").contains("private-socks-marker"));
    assert!(!serde_json::to_string(&socks).unwrap().contains("private-socks-marker"));

    let l2tp = deserialize::<PppL2tpSecret>(&row(&[
        ("address", "192.0.2.2/32"),
        ("secret", "private-l2tp-marker"),
        ("comment", "audit-l2tp-secret"),
    ]))
    .unwrap();
    assert_eq!(l2tp.address.as_ref().map(IpPrefix::as_str), Some("192.0.2.2/32"));
    assert!(l2tp.secret.is_some());
    assert!(!format!("{l2tp:?}").contains("private-l2tp-marker"));
    assert!(!serde_json::to_string(&l2tp).unwrap().contains("private-l2tp-marker"));
}
