// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression fixtures for additional CHR endpoint rows and sensitive fields.

use mikrotik_types::Row;
use mikrotik_types::api::interface::InterfaceBridgeMsti;
use mikrotik_types::api::interface::LteApn;
use mikrotik_types::api::ip::IpDhcpServerConfig;
use mikrotik_types::api::ip::IpTrafficFlowIpfix;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::api::routing::RoutingOspfInstance;
use mikrotik_types::api::routing::RoutingRule;
use mikrotik_types::api::service::PppSecret;
use mikrotik_types::api::system::SafeMode;
use mikrotik_types::api::system::SystemDefaultConfiguration;
use mikrotik_types::deserialize;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn cataloged_v6_and_v7_rows_use_their_exact_wire_field_names() {
    let msti = deserialize::<InterfaceBridgeMsti>(&row(&[(".id", "*1"), ("vlan-mapping", "10,20")])).unwrap();
    assert_eq!(msti.vlan_mapping.as_deref(), Some("10,20"));
    let ospf = deserialize::<RoutingOspfInstance>(&row(&[("name", "default"), ("disabled", "false")])).unwrap();
    assert_eq!(ospf.disabled, Some(false));
    let ipfix = deserialize::<IpTrafficFlowIpfix>(&row(&[("bytes", "true"), ("tcp-flags", "false")])).unwrap();
    assert_eq!(ipfix.tcp_flags, Some(false));
    assert!(deserialize::<RoutingOspfInstance>(&row(&[("disabled", "broken")])).is_err());
}

#[test]
fn configured_lte_apn_comment_and_flags_decode_without_modem_hardware() {
    let apn = deserialize::<LteApn>(&row(&[
        (".id", "*1"),
        ("name", "audit-lte-variant"),
        ("apn", "mobile.audit.invalid"),
        ("ip-type", "ipv4"),
        ("add-default-route", "false"),
        ("use-peer-dns", "false"),
        ("comment", "audit-lte-variant"),
    ]))
    .unwrap();
    assert_eq!(apn.comment.as_deref(), Some("audit-lte-variant"));
    assert_eq!(apn.add_default_route, Some(false));
    assert_eq!(apn.use_peer_dns, Some(false));
    assert!(deserialize::<LteApn>(&row(&[("use-peer-dns", "invalid")])).is_err());
}

#[test]
fn newly_collected_credentials_and_scripts_are_redacted() {
    let config = deserialize::<IpDhcpServerConfig>(&row(&[("radius-password", "test-secret")])).unwrap();
    assert_eq!(config.radius_password.as_ref().unwrap().expose_secret(), "test-secret");
    assert!(!format!("{config:?}").contains("test-secret"));
    let serialized = serde_json::to_string(&config).unwrap();
    assert!(!serialized.contains("test-secret"));

    let script = deserialize::<SystemDefaultConfiguration>(&row(&[("script", "test-secret")])).unwrap();
    assert_eq!(script.script.as_ref().unwrap().expose_secret(), "test-secret");
    assert!(!format!("{script:?}").contains("test-secret"));
    assert!(!serde_json::to_string(&script).unwrap().contains("test-secret"));

    let ppp = deserialize::<PppSecret>(&row(&[
        (".id", "*1"),
        ("name", "test-user"),
        ("comment", "fixture-user"),
        ("password", "test-secret"),
        ("limit-bytes-in", "2048"),
    ]))
    .unwrap();
    assert_eq!(ppp.limit_bytes_in, Some(2048));
    assert_eq!(ppp.comment.as_deref(), Some("fixture-user"));
    assert_eq!(ppp.password.as_ref().unwrap().expose_secret(), "test-secret");
    assert!(!format!("{ppp:?}").contains("test-secret"));
    assert!(!serde_json::to_string(&ppp).unwrap().contains("test-secret"));
    assert!(deserialize::<PppSecret>(&row(&[("limit-bytes-in", "invalid")])).is_err());
}

#[test]
fn configured_routing_rule_rejects_an_invalid_boolean() {
    let rule = deserialize::<RoutingRule>(&row(&[(".id", "*1"), ("inactive", "false")])).unwrap();
    assert_eq!(rule.inactive, Some(false));
    assert!(deserialize::<RoutingRule>(&row(&[("inactive", "maybe")])).is_err());
}

#[test]
fn established_bgp_session_decodes_dynamic_counters_and_timers() {
    let session = deserialize::<BgpSession>(&row(&[
        (".id", "*2800001"),
        ("name", "R1-R2-1"),
        ("established", "true"),
        ("hold-time", "3m"),
        ("keepalive-time", "1m"),
        ("last-started", "2026-10-02 16:43:21"),
        ("local.address", "192.0.2.1"),
        ("local.afi", "ip"),
        ("local.as", "65001"),
        ("local.bytes", "19"),
        ("local.capabilities", "mp,rr,enhe,gr,as4"),
        ("local.cluster-id", "10.0.0.1"),
        ("local.id", "10.0.0.1"),
        ("local.messages", "1"),
        ("remote.address", "192.0.2.2"),
        ("remote.afi", "ip"),
        ("remote.as", "65002"),
        ("remote.bytes", "19"),
        ("remote.capabilities", "mp,rr,enhe,gr,as4"),
        ("remote.id", "10.0.0.2"),
        ("remote.messages", "1"),
        ("input.procid", "20"),
        ("output.procid", "20"),
        ("prefix-count", "0"),
        ("uptime", "780ms"),
    ]))
    .unwrap();
    assert_eq!(session.established, Some(true));
    assert_eq!(session.local_as, Some(65001));
    assert_eq!(session.remote_as, Some(65002));
    assert_eq!(session.remote_capabilities, ["mp", "rr", "enhe", "gr", "as4"]);
    assert_eq!(session.uptime.unwrap().as_duration().as_millis(), 780);
    assert!(deserialize::<BgpSession>(&row(&[("remote.bytes", "not-a-number")])).is_err());
}

#[test]
fn safe_mode_reports_ownership_only_while_active() {
    let inactive = deserialize::<SafeMode>(&row(&[("current", "false"), ("enabled", "false")])).unwrap();
    assert_eq!(inactive.enabled, Some(false));
    assert_eq!((inactive.owner, inactive.user), (None, None));

    let active = deserialize::<SafeMode>(&row(&[
        ("current", "true"),
        ("enabled", "true"),
        ("owner", "api"),
        ("user", "admin"),
    ]))
    .unwrap();
    assert_eq!(active.enabled, Some(true));
    assert_eq!(active.owner.as_deref(), Some("api"));
    assert_eq!(active.user.as_deref(), Some("admin"));
    assert!(deserialize::<SafeMode>(&row(&[("enabled", "invalid")])).is_err());
}
