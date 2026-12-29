// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared domain values must retain their wire spelling across different menus.

use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::interface::InterfacePppoeServerServer;
use mikrotik_types::api::interface::VlanInterface;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::IpRouteNexthop;
use mikrotik_types::api::ip::IpService;
use mikrotik_types::api::service::CapsManDatapath;
use mikrotik_types::primitives::ArpMode;
use mikrotik_types::primitives::BridgeHorizon;
use mikrotik_types::primitives::GatewayCheck;
use mikrotik_types::primitives::LoopProtection;
use mikrotik_types::primitives::LoopProtectionStatus;
use mikrotik_types::primitives::Mtu;
use mikrotik_types::primitives::RouterOsTimeZoneOffset;
use mikrotik_types::primitives::TlsVersion;
use mikrotik_types::primitives::UtcOffset;
use mikrotik_types::primitives::interface::ArpTimeout;
use serde_json::json;

#[test]
fn ethernet_and_vlan_share_interface_settings() {
    let row = json!({"arp":"enabled", "arp-timeout":"auto","loop-protect":"default","loop-protect-status":"off"});
    let ethernet: EthernetInterface = serde_json::from_value(row.clone()).unwrap();
    let vlan: VlanInterface = serde_json::from_value(row).unwrap();
    assert_eq!(ethernet.arp, Some(ArpMode::Enabled));
    assert_eq!(ethernet.arp_timeout, Some(ArpTimeout::Auto));
    assert_eq!(ethernet.loop_protect, Some(LoopProtection::Default));
    assert_eq!(ethernet.loop_protect_status, Some(LoopProtectionStatus::Off));
    assert_eq!(ethernet.arp_timeout, vlan.arp_timeout);
    assert_eq!(ethernet.arp, vlan.arp);
    assert_eq!(ethernet.loop_protect_status, vlan.loop_protect_status);
    let timed: VlanInterface = serde_json::from_value(json!({"arp-timeout":"5m"})).unwrap();
    assert!(matches!(timed.arp_timeout, Some(ArpTimeout::Duration(_))));
    assert!(serde_json::from_value::<EthernetInterface>(json!({"arp-timeout":"bad"})).is_err());
}

#[test]
fn unknown_modes_and_distinct_gateway_spellings_survive() {
    let dhcp: DhcpClient = serde_json::from_value(json!({"check-gateway":"none"})).unwrap();
    assert_eq!(dhcp.check_gateway, Some(GatewayCheck::None));
    assert_eq!(DhcpClient::default().check_gateway, None);
    for (value, expected) in [
        ("icmp", GatewayCheck::Icmp),
        ("ping", GatewayCheck::Ping),
        ("new-method", GatewayCheck::Unknown("new-method".into())),
    ] {
        let row: IpRouteNexthop = serde_json::from_value(json!({"check-gateway":value})).unwrap();
        assert_eq!(row.check_gateway, Some(expected));
        assert_eq!(serde_json::to_value(row).unwrap()["check-gateway"], value);
    }
    let service: IpService = serde_json::from_value(json!({"tls-version":"any"})).unwrap();
    assert_eq!(service.tls_version, Some(TlsVersion::Any));
    let vlan: VlanInterface =
        serde_json::from_value(json!({"arp":"new-mode","loop-protect-status":"new-state"})).unwrap();
    let row = serde_json::to_value(vlan).unwrap();
    assert_eq!(row["arp"], "new-mode");
    assert_eq!(row["loop-protect-status"], "new-state");
}

#[test]
fn automatic_and_explicit_sizes_are_distinct() {
    let server: InterfacePppoeServerServer =
        serde_json::from_value(json!({"max-mtu":"auto","max-mru":"1450"})).unwrap();
    assert_eq!(server.max_mtu, Some(Mtu::Auto));
    assert_eq!(server.max_mru, Some(Mtu::Bytes(1450)));
    let profile: CapsManDatapath = serde_json::from_value(json!({"mtu":"1430","bridge-horizon":"5"})).unwrap();
    assert_eq!(profile.mtu, Some(Mtu::Bytes(1430)));
    assert_eq!(profile.bridge_horizon, Some(BridgeHorizon::Group(5)));
    assert!(serde_json::from_value::<CapsManDatapath>(json!({"mtu":"invalid"})).is_err());
}

#[test]
fn clock_offset_requires_a_sign_and_a_value_under_one_day() {
    assert_eq!("+5:30".parse::<RouterOsTimeZoneOffset>().unwrap().minutes(), 330);
    assert!("+5:30".parse::<UtcOffset>().is_err());
    for wire in ["+05:30", "-00:30", "-23:59"] {
        let clock = wire.parse::<RouterOsTimeZoneOffset>().unwrap();
        let manual = wire.parse::<UtcOffset>().unwrap();
        assert_eq!(i32::from(clock.minutes()) * 60, manual.as_seconds());
        assert_eq!(clock.to_string(), wire);
    }
    for wire in ["05:30", "+24:00", "-99:59"] {
        assert!(wire.parse::<UtcOffset>().is_ok());
        assert!(wire.parse::<RouterOsTimeZoneOffset>().is_err());
    }
    for invalid in ["--01:00", "+01:-1", "+01:60"] {
        assert!(invalid.parse::<RouterOsTimeZoneOffset>().is_err());
    }
}
