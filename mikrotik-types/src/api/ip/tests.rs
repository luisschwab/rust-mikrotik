// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression tests for ip types.

use alloc::format;
use alloc::string::ToString as _;
use core::time::Duration;

use super::DhcpLease;
use super::FirewallConnectionTracking;
use super::FirewallRule;
use super::HotspotUser;
use super::IpCloud;
use super::IpSettings;
use super::IpsecProfile;
use super::Neighbor;
use super::Route;
use super::Smb;
use super::Ssh;
use crate::Row;
use crate::primitives::ip::ScopedIpAddress;

#[test]
fn neighbor_deserializes_typed_age() {
    let mut row = Row::new();
    row.insert(".id".into(), "*1".into());
    row.insert("age".into(), "45s".into());
    row.insert("uptime".into(), "9w1d1h37m47s".into());

    let neighbor = crate::deserialize::<Neighbor>(&row).expect("neighbor row should deserialize");

    assert_eq!(
        neighbor.age.expect("age should be present").as_duration(),
        Duration::from_secs(45)
    );
    assert_eq!(
        neighbor.uptime.expect("uptime should be present").as_duration(),
        Duration::from_secs(9 * 7 * 24 * 60 * 60 + 24 * 60 * 60 + 60 * 60 + 37 * 60 + 47)
    );
}

#[test]
fn dhcp_lease_deserializes_typed_durations() {
    let mut row = Row::new();
    row.insert(".id".into(), "*D5".into());
    row.insert("age".into(), "5d23h16m26s".into());
    row.insert("expires-after".into(), "3m40s".into());
    row.insert("last-seen".into(), "1m20s".into());

    let lease = crate::deserialize::<DhcpLease>(&row).expect("DHCP lease row should deserialize");

    assert_eq!(
        lease.age.expect("age should be present").as_duration(),
        Duration::from_secs(5 * 24 * 60 * 60 + 23 * 60 * 60 + 16 * 60 + 26)
    );
    assert_eq!(
        lease.expires_after.expect("expiry should be present").as_duration(),
        Duration::from_secs(3 * 60 + 40)
    );
    assert_eq!(
        lease.last_seen.expect("last seen should be present").as_duration(),
        Duration::from_secs(80)
    );
}

#[test]
fn dhcp_lease_deserializes_never_durations() {
    let mut row = Row::new();
    row.insert(".id".into(), "*AD06".into());
    row.insert("expires-after".into(), "never".into());
    row.insert("last-seen".into(), "never".into());

    let lease = crate::deserialize::<DhcpLease>(&row).expect("DHCP lease row should deserialize");

    assert_eq!(
        lease.expires_after.expect("expiry should be present").to_string(),
        "never"
    );
    assert_eq!(
        lease.last_seen.expect("last seen should be present").as_duration(),
        Duration::MAX
    );
}

#[test]
fn ipsec_profile_deserializes_disabled_dpd_interval() {
    let mut row = Row::new();
    row.insert(".id".into(), "*B".into());
    row.insert("name".into(), "DigiSystem - SonicWall".into());
    row.insert("dpd-interval".into(), "disable-dpd".into());
    row.insert("lifetime".into(), "8h".into());

    let profile = crate::deserialize::<IpsecProfile>(&row).expect("IPsec profile row should deserialize");

    assert_eq!(profile.dpd_interval.as_deref(), Some("disable-dpd"));
    assert_eq!(
        profile.lifetime.expect("lifetime should be present").as_duration(),
        Duration::from_secs(8 * 60 * 60)
    );
}

#[test]
fn scoped_ip_address_parses_optional_scope() {
    let scoped = "10.20.10.1%vlan_10_dmz"
        .parse::<ScopedIpAddress>()
        .expect("scoped IP address should parse");

    assert_eq!(scoped.address().to_string(), "10.20.10.1");
    assert_eq!(scoped.scope(), Some("vlan_10_dmz"));
    assert!("10.20.10.1%".parse::<ScopedIpAddress>().is_err());
}

#[test]
fn route_deserializes_scoped_address_interface_and_comment() {
    let mut row = Row::new();
    row.insert(".id".into(), "*80000006".into());
    row.insert("dst-address".into(), "10.20.10.0/24".into());
    row.insert("local-address".into(), "10.20.10.1%vlan_10_dmz".into());
    row.insert("vrf-interface".into(), "ether1".into());
    row.insert("comment".into(), "mikrotik-hq-dmz".into());

    let route = crate::deserialize::<Route>(&row).expect("route row should deserialize");

    let local_address = route.local_address.expect("local address should be present");
    assert_eq!(local_address.address().to_string(), "10.20.10.1");
    assert_eq!(local_address.scope(), Some("vlan_10_dmz"));
    assert_eq!(
        route.vrf_interface.expect("VRF interface should be present").as_str(),
        "ether1"
    );
    assert_eq!(route.comment.as_deref(), Some("mikrotik-hq-dmz"));
}

#[test]
fn firewall_connection_deserializes_live_typed_fields() {
    let mut row = Row::new();
    row.insert(".id".into(), "*2".into());
    row.insert("protocol".into(), "udp".into());
    row.insert("src-address".into(), "10.20.20.10".into());
    row.insert("dst-address".into(), "10.20.20.1".into());
    row.insert("timeout".into(), "1s".into());
    row.insert("orig-bytes".into(), "42".into());
    row.insert("assured".into(), "false".into());

    let connection =
        crate::deserialize::<super::FirewallConnection>(&row).expect("firewall connection row should deserialize");

    assert_eq!(connection.protocol.as_deref(), Some("udp"));
    assert_eq!(connection.timeout.expect("timeout should be present").to_string(), "1s");
    assert_eq!(connection.orig_bytes, Some(42));
    assert_eq!(connection.assured, Some(false));
}

#[test]
fn firewall_nat_rule_deserializes_translation_target() {
    let mut row = Row::new();
    row.insert("chain".into(), "dstnat".into());
    row.insert("action".into(), "dst-nat".into());
    row.insert("in-interface".into(), "ether1".into());
    row.insert("dst-address".into(), "192.0.2.50".into());
    row.insert("to-addresses".into(), "10.0.0.50".into());
    row.insert("to-ports".into(), "443".into());

    let rule = crate::deserialize::<FirewallRule>(&row).expect("NAT rule should deserialize");

    assert_eq!(rule.in_interface.as_deref(), Some("ether1"));
    assert_eq!(rule.to_addresses.as_deref(), Some("10.0.0.50"));
    assert_eq!(rule.to_ports.as_deref(), Some("443"));
}

#[test]
fn hotspot_password_is_typed_but_never_debugged_or_serialized() {
    let mut row = Row::new();
    row.insert("name".into(), "audit-user".into());
    row.insert("password".into(), "highly-secret".into());

    let user = crate::deserialize::<HotspotUser>(&row).expect("hotspot user row should deserialize");
    let password = user.password.as_ref().expect("password should be present");

    assert_eq!(password.expose_secret(), "highly-secret");
    assert!(!format!("{user:?}").contains("highly-secret"));
    assert!(
        !serde_json::to_string(&user)
            .expect("hotspot user should serialize")
            .contains("highly-secret")
    );
}

#[test]
fn symbolic_policy_fields_do_not_collapse_to_booleans() {
    let tracking =
        crate::deserialize::<FirewallConnectionTracking>(&Row::from([("enabled".to_string(), "auto".to_string())]))
            .expect("connection tracking policy should deserialize");
    let cloud = crate::deserialize::<IpCloud>(&Row::from([("ddns-enabled".to_string(), "auto".to_string())]))
        .expect("cloud policy should deserialize");
    let settings = crate::deserialize::<IpSettings>(&Row::from([(
        "tcp-timestamps".to_string(),
        "random-offset".to_string(),
    )]))
    .expect("TCP timestamp policy should deserialize");
    let smb = crate::deserialize::<Smb>(&Row::from([("enabled".to_string(), "auto".to_string())]))
        .expect("SMB policy should deserialize");
    let ssh = crate::deserialize::<Ssh>(&Row::from([(
        "password-authentication".to_string(),
        "yes-if-no-key".to_string(),
    )]))
    .expect("SSH password policy should deserialize");

    assert_eq!(tracking.enabled.as_deref(), Some("auto"));
    assert_eq!(cloud.ddns_enabled.as_deref(), Some("auto"));
    assert_eq!(settings.tcp_timestamps.as_deref(), Some("random-offset"));
    assert_eq!(smb.enabled.as_deref(), Some("auto"));
    assert_eq!(ssh.password_authentication.as_deref(), Some("yes-if-no-key"));
}
