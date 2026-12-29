// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode configured CHR rule and monitor rows across the v6/v7 fixtures.

use mikrotik_types::Row;
use mikrotik_types::api::ip::DhcpServerMatcher;
use mikrotik_types::api::ip::HotspotWalledGardenIpRule;
use mikrotik_types::api::ip::NatPmpInterface;
use mikrotik_types::api::tool::TrafficMonitor;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn hotspot_ip_rule_and_traffic_monitor_decode() {
    let rule = deserialize::<HotspotWalledGardenIpRule>(&row(&[
        (".id", "*1"),
        ("action", "accept"),
        ("protocol", "tcp"),
        ("dst-address", "192.0.2.0/24"),
        ("dst-port", "80"),
        ("invalid", "false"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(rule.protocol.as_deref(), Some("tcp"));
    assert_eq!(rule.disabled, Some(true));
    assert_eq!(rule.invalid, Some(false));
    assert!(deserialize::<HotspotWalledGardenIpRule>(&row(&[("disabled", "maybe")])).is_err());

    let monitor = deserialize::<TrafficMonitor>(&row(&[
        (".id", "*2"),
        ("name", "audit-traffic-monitor"),
        ("interface", "audit-vlan"),
        ("traffic", "received"),
        ("trigger", "above"),
        ("threshold", "1M"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(monitor.traffic.as_deref(), Some("received"));
    assert_eq!(monitor.disabled, Some(true));
}

#[test]
fn v7_matcher_and_nat_pmp_interface_decode() {
    let matcher = deserialize::<DhcpServerMatcher>(&row(&[
        (".id", "*3"),
        ("name", "audit-matcher"),
        ("server", "audit-dhcp"),
        ("code", "60"),
        ("matching-type", "exact"),
        ("value", "MSFT"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(matcher.code, Some(60));
    assert_eq!(matcher.matching_type.as_deref(), Some("exact"));
    assert!(deserialize::<DhcpServerMatcher>(&row(&[("code", "NaN")])).is_err());

    let interface = deserialize::<NatPmpInterface>(&row(&[
        (".id", "*4"),
        ("interface", "audit-vlan"),
        ("type", "internal"),
        ("forced-ip", "192.0.2.1"),
        ("dynamic", "false"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(interface.r#type.as_deref(), Some("internal"));
    assert_eq!(
        interface.forced_ip.map(|address| address.to_string()).as_deref(),
        Some("192.0.2.1")
    );
    assert_eq!(interface.disabled, Some(true));
    assert_eq!(interface.dynamic, Some(false));
}
