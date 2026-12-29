// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed `RouterOS` 7 VPLS and IP packing rows observed on CHR.

use mikrotik_types::api::interface::Dot1xAuthType;
use mikrotik_types::api::interface::Dot1xMacAuthMode;
use mikrotik_types::api::interface::Dot1xRadiusMacFormat;
use mikrotik_types::api::interface::Dot1xServer;
use mikrotik_types::api::interface::VplsInterface;
use mikrotik_types::api::interface::VplsPwControlWord;
use mikrotik_types::api::ip::IpPacking;
use mikrotik_types::api::ip::IpPackingMode;
use serde_json::json;

#[test]
fn v7_vpls_peer_and_packing_row_decode() {
    let vpls: VplsInterface = serde_json::from_value(json!({
        ".id": "*1", "name": "audit-vpls", "peer": "192.0.2.99",
        "vpls-id": "1:1", "arp-timeout": "5m", "arp": "enabled",
        "mtu": "1400", "pw-l2mtu": "1500", "pw-control-word": "default",
        "disable-running-check": "true",
        "mac-address": "02:00:00:00:00:01", "running": "false",
        "disabled": "true", "comment": "audit-vpls"
    }))
    .unwrap();
    assert_eq!(vpls.peer.unwrap().to_string(), "192.0.2.99");
    assert!(vpls.remote_peer.is_none());
    assert_eq!(vpls.pw_l2mtu, Some(1500));
    assert_eq!(vpls.pw_control_word, Some(VplsPwControlWord::Default));
    assert_eq!(vpls.disable_running_check, Some(true));

    let enabled: VplsInterface = serde_json::from_value(json!({ "pw-control-word": "enabled" })).unwrap();
    let disabled: VplsInterface = serde_json::from_value(json!({ "pw-control-word": "disabled" })).unwrap();
    assert_eq!(enabled.pw_control_word, Some(VplsPwControlWord::Enabled));
    assert_eq!(disabled.pw_control_word, Some(VplsPwControlWord::Disabled));

    let packing: IpPacking = serde_json::from_value(json!({
        ".id": "*2", "aggregated-size": "1500", "interface": "audit-bridge",
        "packing": "none", "unpacking": "none", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(packing.aggregated_size, Some(1500));
    assert_eq!(packing.unpacking, Some(IpPackingMode::None));
}

#[test]
fn packing_modes_observed_on_v6_and_v7_decode() {
    for (wire, mode) in [
        ("none", IpPackingMode::None),
        ("simple", IpPackingMode::Simple),
        ("compress-headers", IpPackingMode::CompressHeaders),
        ("compress-all", IpPackingMode::CompressAll),
    ] {
        let packing: IpPacking = serde_json::from_value(json!({ "packing": wire, "unpacking": wire })).unwrap();
        assert_eq!(packing.packing, Some(mode));
        assert_eq!(packing.unpacking, Some(mode));
    }
}

#[test]
fn v7_rich_dot1x_methods_and_mac_format_decode() {
    let server: Dot1xServer = serde_json::from_value(json!({
        ".id": "*1", "interface": "ether1", "auth-types": "dot1x,mac-auth",
        "accounting": "true", "interim-update": "5m",
        "mac-auth-mode": "mac-as-username-and-password",
        "radius-mac-format": "XX:XX:XX:XX:XX:XX", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(server.auth_types, vec![Dot1xAuthType::Dot1x, Dot1xAuthType::MacAuth]);
    assert_eq!(server.mac_auth_mode, Some(Dot1xMacAuthMode::MacAsUsernameAndPassword));
    assert_eq!(server.radius_mac_format, Some(Dot1xRadiusMacFormat::UpperColon));
    assert!(server.interim_update.is_some());
}
