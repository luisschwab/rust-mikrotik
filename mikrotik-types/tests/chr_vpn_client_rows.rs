// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode disabled VPN clients seen on both CHR major versions.

use mikrotik_types::Row;
use mikrotik_types::api::interface::Interface;
use mikrotik_types::api::interface::L2tpClientInterface;
use mikrotik_types::api::interface::OvpnClientInterface;
use mikrotik_types::api::interface::PptpClientInterface;
use mikrotik_types::api::interface::SstpClientInterface;
use mikrotik_types::api::queue::QueueInterface;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::interface::Mtu;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn assert_secret_hidden<T: core::fmt::Debug + serde::Serialize>(value: &T, marker: &str) {
    assert!(!format!("{value:?}").contains(marker));
    assert!(!serde_json::to_string(value).unwrap().contains(marker));
}

#[test]
fn l2tp_and_pptp_rows_decode_versions_and_hide_passwords() {
    let l2tp = deserialize::<L2tpClientInterface>(&row(&[
        (".id", "*1"),
        ("name", "audit-l2tp-client"),
        ("connect-to", "192.0.2.2"),
        ("max-mru", "auto"),
        ("allow-fast-path", "true"),
        ("use-ipsec", "no"),
        ("add-default-route", "true"),
        ("default-route-distance", "250"),
        ("password", "private-l2tp-password"),
        ("ipsec-secret", "private-l2tp-ipsec"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(l2tp.max_mru, Some(Mtu::Auto));
    assert_eq!(l2tp.allow_fast_path, Some(true));
    assert_eq!(l2tp.default_route_distance, Some(250));
    assert_secret_hidden(&l2tp, "private-l2tp-password");
    assert_secret_hidden(&l2tp, "private-l2tp-ipsec");

    let pptp = deserialize::<PptpClientInterface>(&row(&[
        ("name", "audit-pptp-client"),
        (".about", "legacy transport advisory"),
        ("default-route-distance", "250"),
        ("password", "private-pptp-password"),
        ("running", "false"),
    ]))
    .unwrap();
    assert_eq!(pptp.about.as_deref(), Some("legacy transport advisory"));
    assert_eq!(pptp.default_route_distance, Some(250));
    assert_secret_hidden(&pptp, "private-pptp-password");

    let aggregate = deserialize::<Interface>(&row(&[("name", "audit-pptp-client"), (".about", "advisory")])).unwrap();
    let queue =
        deserialize::<QueueInterface>(&row(&[("interface", "audit-pptp-client"), (".about", "advisory")])).unwrap();
    assert_eq!(aggregate.about.as_deref(), Some("advisory"));
    assert_eq!(queue.about.as_deref(), Some("advisory"));
}

#[test]
fn sstp_and_openvpn_rows_decode_optional_state_and_hide_passwords() {
    let sstp = deserialize::<SstpClientInterface>(&row(&[
        ("name", "audit-sstp-client"),
        ("connect-to", "192.0.2.2"),
        ("max-mtu", "auto"),
        ("verify-server-certificate", "false"),
        ("default-route-distance", "250"),
        ("password", "private-sstp-password"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(sstp.max_mtu, Some(Mtu::Auto));
    assert_eq!(sstp.verify_server_certificate, Some(false));
    assert_eq!(sstp.default_route_distance, Some(250));
    assert_secret_hidden(&sstp, "private-sstp-password");

    let ovpn = deserialize::<OvpnClientInterface>(&row(&[
        ("name", "audit-ovpn-client"),
        ("connect-to", "192.0.2.2"),
        ("port", "1194"),
        ("route-nopull", "false"),
        ("add-default-route", "true"),
        ("password", "private-ovpn-password"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(ovpn.port, Some(1194));
    assert_eq!(ovpn.route_nopull, Some(false));
    assert_eq!(ovpn.add_default_route, Some(true));
    assert_secret_hidden(&ovpn, "private-ovpn-password");
    assert!(deserialize::<OvpnClientInterface>(&row(&[("route-nopull", "invalid")])).is_err());
}
