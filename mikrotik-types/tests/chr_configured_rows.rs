// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode the additional CHR fixture rows with validated scalar fields.

use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgeNat;
use mikrotik_types::api::interface::MacvlanInterface;
use mikrotik_types::api::interface::SixToFourInterface;
use mikrotik_types::api::interface::VrrpInterface;
use mikrotik_types::api::ip::DhcpRelay;
use mikrotik_types::api::ip::DhcpServerOption;
use mikrotik_types::api::ip::FirewallLayer7Protocol;
use mikrotik_types::api::ip::HotspotIpBinding;
use mikrotik_types::api::ip::TrafficFlowTarget;
use mikrotik_types::api::queue::QueueTree;
use mikrotik_types::api::tool::Netwatch;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::interface::Mtu;

/// Build a wire row without JSON value coercion.
fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn configured_interface_rows_decode_state_and_reject_invalid_scalars() {
    let six_to_four = deserialize::<SixToFourInterface>(&row(&[
        (".id", "*1"),
        ("name", "audit-6to4"),
        ("remote-address", "192.0.2.2"),
        ("mtu", "1280"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(six_to_four.remote_address.unwrap().to_string(), "192.0.2.2");
    assert_eq!(six_to_four.mtu, Some(Mtu::Bytes(1280)));
    assert_eq!(six_to_four.disabled, Some(true));
    let automatic = deserialize::<SixToFourInterface>(&row(&[("mtu", "auto"), ("clamp-tcp-mss", "true")])).unwrap();
    assert_eq!(automatic.mtu, Some(Mtu::Auto));
    assert_eq!(automatic.clamp_tcp_mss, Some(true));
    assert!(deserialize::<SixToFourInterface>(&row(&[("remote-address", "not-an-ip")])).is_err());

    let nat = deserialize::<BridgeNat>(&row(&[
        ("chain", "dstnat"),
        ("mac-protocol", "ip"),
        ("dst-address", "198.51.100.0/24"),
        ("action", "accept"),
        ("packets", "42"),
        ("bytes", "4096"),
        ("invalid", "false"),
    ]))
    .unwrap();
    assert_eq!(nat.packets, Some(42));
    assert_eq!(nat.bytes, Some(4096));
    assert_eq!(nat.invalid, Some(false));
    assert_eq!(nat.mac_protocol.as_deref(), Some("ip"));
    assert_eq!(nat.dst_address.unwrap().to_string(), "198.51.100.0/24");
    assert!(deserialize::<BridgeNat>(&row(&[("dst-address", "bad-prefix")])).is_err());
    assert!(deserialize::<BridgeNat>(&row(&[("packets", "NaN")])).is_err());

    let vrrp = deserialize::<VrrpInterface>(&row(&[
        ("name", "audit-vrrp"),
        ("interface", "audit-loop"),
        ("vrid", "90"),
        ("priority", "100"),
        ("version", "3"),
        ("interval", "1s"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(vrrp.vrid, Some(90));
    assert_eq!(vrrp.priority, Some(100));
    assert!(vrrp.interval.is_some());
    assert!(deserialize::<VrrpInterface>(&row(&[("vrid", "256")])).is_err());
}

#[test]
fn configured_ip_and_queue_rows_decode_values_and_reject_invalid_scalars() {
    let relay = deserialize::<DhcpRelay>(&row(&[
        ("name", "audit-relay"),
        ("interface", "audit-vlan"),
        ("local-address", "0.0.0.0"),
        ("dhcp-server", "192.0.2.2"),
        ("disabled", "true"),
        ("invalid", "false"),
    ]))
    .unwrap();
    assert_eq!(relay.dhcp_server.as_deref(), Some("192.0.2.2"));
    assert_eq!(relay.disabled, Some(true));
    assert!(deserialize::<DhcpRelay>(&row(&[("invalid", "maybe")])).is_err());

    let layer7 = deserialize::<FirewallLayer7Protocol>(&row(&[
        ("name", "audit-l7"),
        ("regexp", "^audit$"),
        ("comment", "audit-l7"),
    ]))
    .unwrap();
    assert_eq!(layer7.regexp.as_deref(), Some("^audit$"));

    let queue = deserialize::<QueueTree>(&row(&[
        ("name", "audit-tree"),
        ("priority", "8"),
        ("rate", "1000"),
        ("packet-rate", "10"),
        ("bytes", "4096"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(queue.rate, Some(1000));
    assert_eq!(queue.packet_rate, Some(10));
    assert_eq!(queue.disabled, Some(true));
    assert!(deserialize::<QueueTree>(&row(&[("bytes", "NaN")])).is_err());
}

#[test]
fn newly_populated_ip_rows_decode_across_v6_and_v7_shapes() {
    let option = deserialize::<DhcpServerOption>(&row(&[
        (".id", "*1"),
        ("name", "audit-dhcp-option"),
        ("code", "224"),
        ("value", "0x01020304"),
        ("raw-value", "01020304"),
    ]))
    .unwrap();
    assert_eq!(option.code, Some(224));
    assert!(deserialize::<DhcpServerOption>(&row(&[("code", "256")])).is_err());

    let binding = deserialize::<HotspotIpBinding>(&row(&[
        ("address", "198.18.4.10"),
        ("type", "bypassed"),
        ("bypassed", "true"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(binding.binding_type.as_deref(), Some("bypassed"));
    assert_eq!(binding.bypassed, Some(true));
    assert!(deserialize::<HotspotIpBinding>(&row(&[("bypassed", "maybe")])).is_err());
    let blocked = deserialize::<HotspotIpBinding>(&row(&[
        (".id", "*2"),
        ("address", "198.18.4.11"),
        ("type", "blocked"),
        ("blocked", "true"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(blocked.blocked, Some(true));
    assert_eq!(blocked.bypassed, None);
    assert_eq!(blocked.binding_type.as_deref(), Some("blocked"));
    assert!(deserialize::<HotspotIpBinding>(&row(&[("blocked", "maybe")])).is_err());

    let target = deserialize::<TrafficFlowTarget>(&row(&[
        ("dst-address", "192.0.2.2"),
        ("src-address", "0.0.0.0"),
        ("port", "2055"),
        ("version", "9"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(target.port, Some(2055));
    assert_eq!(target.dst_address.unwrap().to_string(), "192.0.2.2");
    assert!(deserialize::<TrafficFlowTarget>(&row(&[("port", "65536")])).is_err());
}

#[test]
fn newly_populated_interface_and_tool_rows_decode_and_keep_scripts_private() {
    let macvlan = deserialize::<MacvlanInterface>(&row(&[
        ("name", "audit-macvlan"),
        ("interface", "audit-loop"),
        ("mode", "private"),
        ("mtu", "1500"),
        ("running", "false"),
    ]))
    .unwrap();
    assert_eq!(macvlan.mtu, Some(Mtu::Bytes(1500)));
    assert!(deserialize::<MacvlanInterface>(&row(&[("running", "maybe")])).is_err());

    let netwatch = deserialize::<Netwatch>(&row(&[
        ("host", "192.0.2.2"),
        ("type", "simple"),
        ("interval", "1m"),
        ("disabled", "true"),
        ("up-script", ":put \"private marker\""),
    ]))
    .unwrap();
    assert_eq!(netwatch.host.as_deref(), Some("192.0.2.2"));
    assert!(netwatch.up_script.is_some());
    assert!(!format!("{netwatch:?}").contains("private marker"));
    assert!(!serde_json::to_string(&netwatch).unwrap().contains("private marker"));
    assert!(deserialize::<Netwatch>(&row(&[("interval", "not-a-duration")])).is_err());
    let legacy = deserialize::<Netwatch>(&row(&[
        ("host", "192.0.2.2"),
        ("since", "oct/02/2026 22:00:00"),
        ("timeout", "1s"),
    ]))
    .unwrap();
    assert_eq!(legacy.timeout.as_deref(), Some("1s"));
}
