// SPDX-License-Identifier: MIT OR Apache-2.0

//! Configured bridge and firewall CALEA rows on v6 and v7 CHR.

use core::net::IpAddr;

use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgeCaleaRule;
use mikrotik_types::api::ip::FirewallCaleaRule;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn calea_rows_decode_all_observed_fields_with_typed_counters_and_target() {
    let common = row(&[
        (".id", "*1"),
        ("action", "sniff"),
        ("bytes", "0"),
        ("chain", "forward"),
        ("comment", "audit-calea"),
        ("disabled", "true"),
        ("dst-address", "198.19.0.0/24"),
        ("dst-port", "443"),
        ("dynamic", "false"),
        ("invalid", "false"),
        ("packets", "0"),
        ("sniff-target", "192.0.2.55"),
        ("sniff-target-port", "37008"),
        ("src-address", "198.18.0.0/24"),
    ]);
    let mut bridge_fields = common.clone();
    bridge_fields.insert("ip-protocol".to_owned(), "tcp".to_owned());
    bridge_fields.insert("mac-protocol".to_owned(), "ip".to_owned());
    let bridge = deserialize::<BridgeCaleaRule>(&bridge_fields).unwrap();
    let mut firewall_fields = common;
    firewall_fields.insert("protocol".to_owned(), "tcp".to_owned());
    let firewall = deserialize::<FirewallCaleaRule>(&firewall_fields).unwrap();
    let target: IpAddr = "192.0.2.55".parse().unwrap();
    assert_eq!(bridge.sniff_target, Some(target));
    assert_eq!(firewall.sniff_target, Some(target));
    assert_eq!(bridge.sniff_target_port, Some(37_008));
    assert_eq!(firewall.sniff_target_port, Some(37_008));
    assert_eq!(bridge.bytes, Some(0));
    assert_eq!(firewall.packets, Some(0));
    assert_eq!(bridge.disabled, Some(true));
    assert_eq!(firewall.invalid, Some(false));
    assert_eq!(bridge.action.as_deref(), Some("sniff"));
    assert_eq!(bridge.mac_protocol.as_deref(), Some("ip"));
    assert_eq!(bridge.ip_protocol.as_deref(), Some("tcp"));
    assert_eq!(bridge.dst_port.as_deref(), Some("443"));
    assert_eq!(bridge.src_address.as_deref(), Some("198.18.0.0/24"));
    assert_eq!(firewall.chain.as_deref(), Some("forward"));
    assert_eq!(firewall.protocol.as_deref(), Some("tcp"));
    assert_eq!(firewall.dst_address.as_deref(), Some("198.19.0.0/24"));
    assert!(deserialize::<BridgeCaleaRule>(&row(&[("sniff-target", "not-an-ip")])).is_err());
    assert!(deserialize::<FirewallCaleaRule>(&row(&[("bytes", "invalid")])).is_err());
    assert!(deserialize::<BridgeCaleaRule>(&row(&[("sniff-target-port", "invalid")])).is_err());
}
