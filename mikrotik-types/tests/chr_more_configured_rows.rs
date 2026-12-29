// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode software-only access, DHCP, and bonding rows observed on CHR.

use mikrotik_types::Row;
use mikrotik_types::api::interface::BondingInterface;
use mikrotik_types::api::ip::DhcpServerAlert;
use mikrotik_types::api::ip::DhcpServerOptionSet;
use mikrotik_types::api::ip::HotspotWalledGarden;
use mikrotik_types::api::ip::ProxyAccess;
use mikrotik_types::api::ip::SocksAccess;
use mikrotik_types::api::ip::UpnpInterface;
use mikrotik_types::api::tool::ToolGraphingQueue;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn dhcp_rows_decode_observed_identifiers_and_hide_alert_scripts() {
    let option_set = deserialize::<DhcpServerOptionSet>(&row(&[
        (".id", "*1"),
        ("name", "audit-option-set"),
        ("options", "audit-dhcp-option"),
    ]))
    .unwrap();
    assert_eq!(option_set.options.as_deref(), Some("audit-dhcp-option"));

    let alert = deserialize::<DhcpServerAlert>(&row(&[
        (".id", "*2"),
        ("interface", "audit-vlan"),
        ("alert-timeout", "1h"),
        ("disabled", "true"),
        ("invalid", "false"),
        ("on-alert", ":put \"private marker\""),
    ]))
    .unwrap();
    assert_eq!(alert.disabled, Some(true));
    assert!(alert.on_alert.is_some());
    assert!(!format!("{alert:?}").contains("private marker"));
    assert!(!serde_json::to_string(&alert).unwrap().contains("private marker"));
    assert!(deserialize::<DhcpServerAlert>(&row(&[("invalid", "maybe")])).is_err());
}

#[test]
fn access_rules_decode_v6_and_v7_conditional_fields() {
    let walled = deserialize::<HotspotWalledGarden>(&row(&[
        ("dst-host", "*.audit.invalid"),
        ("action", "allow"),
        ("hits", "7"),
        ("dynamic", "false"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(walled.hits, Some(7));
    assert!(deserialize::<HotspotWalledGarden>(&row(&[("hits", "NaN")])).is_err());

    let proxy = deserialize::<ProxyAccess>(&row(&[
        ("dst-address", "198.18.0.0/24"),
        ("action", "allow"),
        ("hits", "0"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(proxy.hits, Some(0));

    let socks = deserialize::<SocksAccess>(&row(&[
        ("dst-address", "198.18.0.0/24"),
        ("action", "allow"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(socks.disabled, Some(true));

    let upnp = deserialize::<UpnpInterface>(&row(&[
        ("interface", "audit-loop"),
        ("type", "internal"),
        ("dynamic", "false"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(upnp.interface_type.as_deref(), Some("internal"));
    assert!(deserialize::<UpnpInterface>(&row(&[("dynamic", "maybe")])).is_err());
}

#[test]
fn bonding_and_graphing_rows_decode_scalar_state() {
    let bond = deserialize::<BondingInterface>(&row(&[
        ("name", "audit-bond"),
        ("slaves", "audit-bond-slave"),
        ("mode", "active-backup"),
        ("min-links", "0"),
        ("mtu", "1500"),
        ("disabled", "true"),
        ("running", "false"),
    ]))
    .unwrap();
    assert_eq!(bond.min_links, Some(0));
    assert_eq!(bond.running, Some(false));
    assert!(deserialize::<BondingInterface>(&row(&[("min-links", "NaN")])).is_err());

    let graph = deserialize::<ToolGraphingQueue>(&row(&[
        ("simple-queue", "audit-simple"),
        ("allow-address", "192.0.2.0/24"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(graph.simple_queue.as_deref(), Some("audit-simple"));
}
