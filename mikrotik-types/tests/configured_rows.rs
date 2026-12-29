// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response fields exposed by the populated version-stress CHR fixtures.

use core::net::IpAddr;

use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::InterfaceListMember;
use mikrotik_types::api::ip::ArpEntry;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::HotspotUser;
use mikrotik_types::api::ip::IpPool;
use mikrotik_types::api::routing::BgpConnection;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::BgpTemplate;
use mikrotik_types::api::service::PppProfile;
use mikrotik_types::api::system::Scheduler;
use serde_json::json;

#[test]
fn configured_row_comments_are_preserved() {
    let value = json!({"comment": "audit-fixture"});
    assert_eq!(
        serde_json::from_value::<InterfaceListMember>(value.clone())
            .unwrap()
            .comment
            .as_deref(),
        Some("audit-fixture")
    );
    assert_eq!(
        serde_json::from_value::<ArpEntry>(value.clone())
            .unwrap()
            .comment
            .as_deref(),
        Some("audit-fixture")
    );
    assert_eq!(
        serde_json::from_value::<BgpPeer>(value.clone())
            .unwrap()
            .comment
            .as_deref(),
        Some("audit-fixture")
    );
    assert_eq!(
        serde_json::from_value::<Scheduler>(value).unwrap().comment.as_deref(),
        Some("audit-fixture")
    );
}

#[test]
fn populated_network_settings_decode_routeros_wire_values() {
    let bridge: Bridge = serde_json::from_value(json!({"querier-uses-bridge-address": "yes"})).unwrap();
    assert_eq!(bridge.querier_uses_bridge_address, Some(true));
    let lease: DhcpLease = serde_json::from_value(json!({"block-access": "true", "blocked": "false"})).unwrap();
    assert_eq!(lease.block_access, Some(true));
    assert_eq!(lease.blocked, Some(false));
    assert!(serde_json::from_value::<DhcpLease>(json!({"block-access": "invalid"})).is_err());
    let pool: IpPool = serde_json::from_value(json!({"name": "audit-ppp", "next-pool": "audit-dhcp"})).unwrap();
    assert_eq!(pool.next_pool.as_deref(), Some("audit-dhcp"));
    let user: HotspotUser = serde_json::from_value(json!({"limit-uptime": "1h"})).unwrap();
    assert_eq!(user.limit_uptime, Some("1h".parse().unwrap()));
    assert!(serde_json::from_value::<HotspotUser>(json!({"limit-uptime": "invalid"})).is_err());
}

#[test]
fn ppp_profile_preserves_dns_servers_and_rate_policy() {
    let profile: PppProfile = serde_json::from_value(json!({
        "name": "audit-ppp",
        "comment": "audit",
        "dns-server": "192.0.2.53,192.0.2.54",
        "rate-limit": "1M/2M"
    }))
    .unwrap();
    assert_eq!(profile.comment.as_deref(), Some("audit"));
    assert_eq!(
        profile.dns_server,
        ["192.0.2.53".parse::<IpAddr>().unwrap(), "192.0.2.54".parse().unwrap()]
    );
    assert_eq!(profile.rate_limit.as_deref(), Some("1M/2M"));
    assert!(serde_json::from_value::<PppProfile>(json!({"dns-server": "not-an-address"})).is_err());
}

#[test]
fn bgp_template_timers_are_visible_on_the_connection() {
    let row = json!({"hold-time": "3m", "keepalive-time": "1m"});
    let template: BgpTemplate = serde_json::from_value(row.clone()).unwrap();
    let connection: BgpConnection = serde_json::from_value(row).unwrap();
    assert_eq!(template.hold_time, Some("3m".parse().unwrap()));
    assert_eq!(template.keepalive_time, Some("1m".parse().unwrap()));
    assert_eq!(connection.hold_time, template.hold_time);
    assert_eq!(connection.keepalive_time, template.keepalive_time);
    let connection: BgpConnection = serde_json::from_value(json!({"comment": "audit-peer"})).unwrap();
    assert_eq!(connection.comment.as_deref(), Some("audit-peer"));
    assert!(serde_json::from_value::<BgpTemplate>(json!({"hold-time": "invalid"})).is_err());
}
