// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for interface types.

use alloc::format;
use alloc::string::ToString as _;
use alloc::vec;

use super::Bridge;
use super::BridgePort;
use super::EthernetSwitch;
use super::EthernetSwitchPort;
use super::Interface;
use super::WifiRegistration;
use super::WireGuardInterface;
use super::WireGuardPeer;
use super::WirelessRegistration;
use crate::Row;
use crate::primitives::interface::InterfaceName;

#[test]
fn interface_deserializes_typed_link_timestamps() {
    let mut row = Row::new();
    row.insert(".id".into(), "*2".into());
    row.insert("name".into(), "ether1".into());
    row.insert("max-l2mtu".into(), "2028".into());
    row.insert("last-link-up-time".into(), "2026-06-04 18:49:35".into());
    row.insert("last-link-down-time".into(), "2026-06-04 18:51:39".into());

    let interface = crate::deserialize::<Interface>(&row).expect("interface row should deserialize");

    assert_eq!(
        interface
            .last_link_up_time
            .expect("link up timestamp should be present")
            .to_string(),
        "2026-06-04 18:49:35"
    );
    assert_eq!(
        interface
            .last_link_down_time
            .expect("link down timestamp should be present")
            .to_string(),
        "2026-06-04 18:51:39"
    );
    assert_eq!(interface.max_l2mtu, Some(2028));
}

#[test]
fn legacy_wireless_registration_deserializes_routeros_v6_and_v7_variants() {
    let mut v6_row = Row::new();
    v6_row.insert(".id".into(), "*7".into());
    v6_row.insert("interface".into(), "wlan1".into());
    v6_row.insert("mac-address".into(), "00:11:22:33:44:55".into());
    v6_row.insert("uptime".into(), "1d2h3m4s".into());
    v6_row.insert("last-activity".into(), "120ms".into());
    v6_row.insert("802.1x-port-enabled".into(), "false".into());
    v6_row.insert("authentication-type".into(), "wpa2-psk".into());
    v6_row.insert("signal-strength".into(), "-64dBm@6Mbps".into());
    v6_row.insert("rx-rate".into(), "54Mbps".into());
    v6_row.insert("tx-rate".into(), "48Mbps".into());

    let registration =
        crate::deserialize::<WirelessRegistration>(&v6_row).expect("v6 legacy registration should deserialize");

    assert_eq!(
        registration.interface.as_ref().map(InterfaceName::as_str),
        Some("wlan1")
    );
    assert_eq!(
        registration.mac_address.map(|address| address.to_string()).as_deref(),
        Some("00:11:22:33:44:55")
    );
    assert_eq!(registration.dot1x_port_enabled, Some(false));
    assert_eq!(registration.signal_strength.as_deref(), Some("-64dBm@6Mbps"));
    assert_eq!(registration.rx_rate.as_deref(), Some("54Mbps"));

    let mut v7_row = Row::new();
    v7_row.insert("interface".into(), "wlan-backhaul".into());
    v7_row.insert("mac-address".into(), "00:11:22:33:44:66".into());
    v7_row.insert("signal-strength".into(), "-59".into());

    let registration =
        crate::deserialize::<WirelessRegistration>(&v7_row).expect("v7 legacy registration should deserialize");

    assert_eq!(registration.dot1x_port_enabled, None);
    assert_eq!(registration.uptime, None);
    assert_eq!(registration.signal_strength.as_deref(), Some("-59"));
}

#[test]
fn wifi_registration_deserializes_routeros_v7_fields() {
    let mut row = Row::new();
    row.insert(".id".into(), "*3".into());
    row.insert("interface".into(), "wifi1".into());
    row.insert("mac-address".into(), "00:AA:BB:CC:DD:EE".into());
    row.insert("uptime".into(), "6h24m21s".into());
    row.insert("last-activity".into(), "0ms".into());
    row.insert("authorized".into(), "true".into());
    row.insert("auth-type".into(), "wpa2-psk".into());
    row.insert("signal".into(), "-72".into());
    row.insert("rx-rate".into(), "360.3Mbps".into());
    row.insert("tx-rate".into(), "432.3Mbps".into());
    row.insert("rx-bits-per-second".into(), "123456".into());
    row.insert("tx-bits-per-second".into(), "654321".into());

    let registration = crate::deserialize::<WifiRegistration>(&row).expect("WiFi registration should deserialize");

    assert_eq!(
        registration.interface.as_ref().map(InterfaceName::as_str),
        Some("wifi1")
    );
    assert_eq!(registration.authorized, Some(true));
    assert_eq!(registration.signal, Some(-72));
    assert_eq!(registration.rx_bits_per_second, Some(123_456));
    assert_eq!(registration.tx_bits_per_second, Some(654_321));
}

#[test]
fn bridge_deserializes_routeros_7_25_multicast_and_mlag_fields() {
    let mut row = Row::new();
    row.insert("last-member-query-interval".into(), "1s".into());
    row.insert("mlag-init-delay".into(), "1m".into());
    row.insert("mlag-lacp-fallback".into(), "true".into());

    let bridge = crate::deserialize::<Bridge>(&row).expect("RouterOS 7.25 bridge should deserialize");
    assert_eq!(bridge.last_member_query_interval, Some("1s".parse().unwrap()));
    assert_eq!(bridge.mlag_init_delay, Some("1m".parse().unwrap()));
    assert_eq!(bridge.mlag_lacp_fallback, Some(true));
    assert_eq!(bridge.last_member_interval, None);
}

#[test]
fn bridge_port_deserializes_live_scalar_fields() {
    let mut row = Row::new();
    row.insert(".id".into(), "*0".into());
    row.insert("interface".into(), "ether2".into());
    row.insert("bridge".into(), "BRIDGE_VLAN".into());
    row.insert("pvid".into(), "10".into());
    row.insert("port-number".into(), "1".into());
    row.insert("status".into(), "in-bridge".into());
    row.insert("bpdu-guard".into(), "false".into());
    row.insert("broadcast-flood".into(), "true".into());
    row.insert("edge-port".into(), "true".into());
    row.insert("ingress-filtering".into(), "true".into());
    row.insert("learning".into(), "true".into());
    row.insert("restricted-role".into(), "false".into());
    row.insert("unknown-unicast-flood".into(), "true".into());
    row.insert("frame-types".into(), "admit-only-untagged-and-priority-tagged".into());
    row.insert("role".into(), "designated-port".into());

    let port = crate::deserialize::<BridgePort>(&row).expect("bridge port row should deserialize");

    assert_eq!(port.pvid, Some(10));
    assert_eq!(port.port_number, Some(1));
    assert_eq!(port.bpdu_guard, Some(false));
    assert_eq!(port.broadcast_flood, Some(true));
    assert_eq!(port.edge_port, Some(true));
    assert_eq!(port.ingress_filtering, Some(true));
    assert_eq!(port.learning, Some(true));
    assert_eq!(port.restricted_role, Some(false));
    assert_eq!(port.unknown_unicast_flood, Some(true));
    assert_eq!(
        port.frame_types.as_deref(),
        Some("admit-only-untagged-and-priority-tagged")
    );
    assert_eq!(port.role.as_deref(), Some("designated-port"));
}

#[test]
fn ethernet_switch_deserializes_comma_list_counters() {
    let mut row = Row::new();
    row.insert(".id".into(), "*0".into());
    row.insert("name".into(), "switch1".into());
    row.insert("type".into(), "MediaTek-MT7621".into());
    row.insert("driver-rx-byte".into(), "11511702323,0".into());
    row.insert("driver-rx-packet".into(), "105007900,0".into());
    row.insert("driver-tx-byte".into(), "448579048,0".into());
    row.insert("driver-tx-packet".into(), "2396222,0".into());
    row.insert("rx-bytes".into(), "157422711,0".into());
    row.insert("tx-bytes".into(), "0,458163936".into());
    row.insert("rx-fcs-error".into(), "0,0".into());
    row.insert("invalid".into(), "false".into());

    let switch = crate::deserialize::<EthernetSwitch>(&row).expect("ethernet switch row should deserialize");

    assert_eq!(switch.switch_type.as_deref(), Some("MediaTek-MT7621"));
    assert_eq!(switch.counters.driver_rx_byte, vec![11_511_702_323, 0]);
    assert_eq!(switch.counters.tx_bytes, vec![0, 458_163_936]);
    assert_eq!(switch.counters.rx_fcs_error, vec![0, 0]);
    assert_eq!(switch.invalid, Some(false));
}

#[test]
fn ethernet_switch_port_deserializes_auto_default_vlan_and_scalar_counters() {
    let mut row = Row::new();
    row.insert(".id".into(), "*1".into());
    row.insert("name".into(), "ether1".into());
    row.insert("switch".into(), "switch1".into());
    row.insert("default-vlan-id".into(), "auto".into());
    row.insert("driver-rx-byte".into(), "39024322928447".into());
    row.insert("rx-bytes".into(), "39218030774158".into());
    row.insert("tx-bytes".into(), "6286125183807".into());
    row.insert("invalid".into(), "false".into());
    row.insert("vlan-header".into(), "leave-as-is".into());
    row.insert("vlan-mode".into(), "disabled".into());

    let port = crate::deserialize::<EthernetSwitchPort>(&row).expect("ethernet switch port row should deserialize");

    assert_eq!(port.default_vlan_id.as_deref(), Some("auto"));
    assert_eq!(port.counters.driver_rx_byte, vec![39_024_322_928_447]);
    assert_eq!(port.counters.rx_bytes, vec![39_218_030_774_158]);
    assert_eq!(port.counters.tx_bytes, vec![6_286_125_183_807]);
    assert_eq!(port.invalid, Some(false));
}

#[test]
fn wireguard_peer_deserializes_live_typed_fields() {
    let mut row = Row::new();
    row.insert(".id".into(), "*1".into());
    row.insert("interface".into(), "wg-hq".into());
    row.insert("allowed-address".into(), "10.20.50.1/32,::/0".into());
    row.insert(
        "client-address".into(),
        "10.71.108.69/32,fc00:bbbb:bbbb:bb01::8:6c44/128".into(),
    );
    row.insert("current-endpoint-port".into(), "42069".into());
    row.insert("last-handshake".into(), "8s".into());
    row.insert("rx".into(), "3391440792".into());

    let peer = crate::deserialize::<WireGuardPeer>(&row).expect("WireGuard peer should deserialize");

    assert_eq!(peer.allowed_address.len(), 2);
    assert_eq!(peer.client_address.len(), 2);
    assert_eq!(peer.current_endpoint_port, Some(42069));
    assert_eq!(
        peer.last_handshake.expect("handshake should be present").to_string(),
        "8s"
    );
    assert_eq!(peer.rx, Some(3_391_440_792));
}

#[test]
fn wireguard_secrets_are_not_formatted_or_serialized() {
    let private = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=";
    let interface = WireGuardInterface {
        private_key: Some(private.parse().unwrap()),
        ..WireGuardInterface::default()
    };
    let peer = WireGuardPeer {
        preshared_key: Some("preshared-secret".to_string()),
        ..WireGuardPeer::default()
    };

    let debug = format!("{interface:?} {peer:?}");
    let serialized = format!(
        "{} {}",
        serde_json::to_string(&interface).unwrap(),
        serde_json::to_string(&peer).unwrap()
    );

    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains(private));
    assert!(!debug.contains("preshared-secret"));
    assert!(!serialized.contains(private));
    assert!(!serialized.contains("preshared-secret"));
    assert!(!serialized.contains("private-key"));
    assert!(!serialized.contains("preshared-key"));
}
