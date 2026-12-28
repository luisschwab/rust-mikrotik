// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode named `OpenVPN` server rows from v7 CHR configuration.

use mikrotik_types::Row;
use mikrotik_types::api::interface::InterfaceOvpnServerServer;
use mikrotik_types::deserialize;

#[test]
fn named_ovpn_server_decodes_configured_scalars() {
    let row = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("name".to_owned(), "audit-ovpn-server".to_owned()),
        ("comment".to_owned(), "audit-ovpn-server".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
        ("enable-tun-ipv6".to_owned(), "false".to_owned()),
        ("ipv6-prefix-len".to_owned(), "64".to_owned()),
        ("max-mtu".to_owned(), "1500".to_owned()),
        ("port".to_owned(), "11950".to_owned()),
        ("push-routes".to_owned(), "192.0.2.0 255.255.255.0".to_owned()),
        ("push-routes-ipv6".to_owned(), "2001:db8:4090::/64".to_owned()),
        ("require-client-certificate".to_owned(), "false".to_owned()),
        ("protocol".to_owned(), "tcp".to_owned()),
    ]);
    let server = deserialize::<InterfaceOvpnServerServer>(&row).unwrap();
    assert_eq!(server.name.as_deref(), Some("audit-ovpn-server"));
    assert_eq!(server.comment.as_deref(), Some("audit-ovpn-server"));
    assert_eq!(server.disabled, Some(true));
    assert_eq!(server.enable_tun_ipv6, Some(false));
    assert_eq!(server.ipv6_prefix_len, Some(64));
    assert_eq!(server.max_mtu, Some(1500));
    assert_eq!(server.port, Some(11950));
    assert_eq!(server.push_routes.as_deref(), Some("192.0.2.0 255.255.255.0"));
    assert_eq!(server.push_routes_ipv6.as_deref(), Some("2001:db8:4090::/64"));
    assert_eq!(server.require_client_certificate, Some(false));
    assert_eq!(server.protocol.as_deref(), Some("tcp"));

    let oldest = deserialize::<InterfaceOvpnServerServer>(&Row::from([(
        "push-routes".to_owned(),
        "192.0.2.0 255.255.255.0".to_owned(),
    )]))
    .unwrap();
    assert_eq!(oldest.push_routes_ipv6, None);
}

#[test]
fn named_ovpn_server_rejects_invalid_scalars() {
    for (field, value) in [
        ("disabled", "invalid"),
        ("enable-tun-ipv6", "invalid"),
        ("ipv6-prefix-len", "129x"),
        ("max-mtu", "invalid"),
        ("port", "65536"),
        ("require-client-certificate", "invalid"),
    ] {
        let row = Row::from([(field.to_owned(), value.to_owned())]);
        assert!(deserialize::<InterfaceOvpnServerServer>(&row).is_err(), "{field}");
    }
}
