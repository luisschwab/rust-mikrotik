// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode IPv6 tunnel rows populated on both old and current `RouterOS` v7 CHRs.

use core::net::IpAddr;

use mikrotik_types::Row;
use mikrotik_types::api::interface::EoipInterface;
use mikrotik_types::api::interface::IpTunnel;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn ipv6_tunnel_addresses_and_identifiers_decode() {
    let gre6 = deserialize::<IpTunnel>(&row(&[
        (".id", "*1"),
        ("name", "audit-gre6"),
        ("local-address", "2001:db8:4090::1"),
        ("remote-address", "2001:db8:4090::2"),
        ("actual-mtu", "1450"),
        ("disabled", "true"),
        ("running", "false"),
    ]))
    .unwrap();
    assert_eq!(gre6.local_address, Some("2001:db8:4090::1".parse::<IpAddr>().unwrap()));
    assert_eq!(gre6.remote_address, Some("2001:db8:4090::2".parse::<IpAddr>().unwrap()));
    assert_eq!(gre6.disabled, Some(true));

    let eoipv6 = deserialize::<EoipInterface>(&row(&[
        (".id", "*2"),
        ("name", "audit-eoipv6"),
        ("local-address", "2001:db8:4090::1"),
        ("remote-address", "2001:db8:4090::2"),
        ("tunnel-id", "4091"),
        ("l2mtu", "1500"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(eoipv6.tunnel_id, Some(4091));
    assert_eq!(eoipv6.disabled, Some(true));

    let ipipv6 = deserialize::<IpTunnel>(&row(&[
        (".id", "*3"),
        ("name", "audit-ipipv6"),
        ("local-address", "2001:db8:4090::1"),
        ("remote-address", "2001:db8:4090::2"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(ipipv6.disabled, Some(true));
    assert!(deserialize::<IpTunnel>(&row(&[("local-address", "not-an-ip")])).is_err());
}
