// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed regressions for endpoints first found by live CHR command discovery.

use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgeFilter;
use mikrotik_types::api::interface::BridgeMdb;
use mikrotik_types::api::interface::EoipInterface;
use mikrotik_types::api::interface::Interface;
use mikrotik_types::api::interface::IpTunnel;
use mikrotik_types::api::interface::MacsecProfile;
use mikrotik_types::api::interface::VxlanInterface;
use mikrotik_types::api::ip::DhcpClientOption;
use mikrotik_types::api::ip::DnsCacheEntry;
use mikrotik_types::api::ip::DnsStaticEntry;
use mikrotik_types::api::ip::HotspotUserProfile;
use mikrotik_types::api::ip::IpSmbUsers;
use mikrotik_types::api::ip::IpsecModeAddress;
use mikrotik_types::api::ip::IpsecModeConfig;
use mikrotik_types::api::ip::IpsecPeer;
use mikrotik_types::api::ip::IpsecSettings;
use mikrotik_types::api::ip::Neighbor;
use mikrotik_types::api::ip::ResponderDnsMode;
use mikrotik_types::api::ip::SmbShare;
use mikrotik_types::api::queue::QueueDirectionNumbers;
use mikrotik_types::api::queue::SimpleQueue;
use mikrotik_types::api::routing::BgpInstance;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::InterfaceMacAddress;
use mikrotik_types::primitives::system::RouterOsDurationOrNone;

/// Construct a fixture without hiding malformed wire values behind JSON coercions.
fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn neighbor_accepts_empty_or_missing_advertised_version() {
    let mut fields = row(&[
        ("interface", "ether1"),
        ("identity", "switch"),
        ("discovered-by", "lldp"),
    ]);
    assert!(deserialize::<Neighbor>(&fields).unwrap().version.is_none());

    fields.insert("version".to_owned(), String::new());
    let neighbor = deserialize::<Neighbor>(&fields).unwrap();
    assert!(neighbor.version.is_none());
    assert_eq!(neighbor.identity.as_deref(), Some("switch"));

    fields.insert("version".to_owned(), "7.19 (stable)".to_owned());
    let neighbor = deserialize::<Neighbor>(&fields).unwrap();
    assert_eq!(neighbor.version.unwrap().as_str(), "7.19 (stable)");
}

#[test]
fn configured_hotspot_dhcp_and_smb_fields_decode_without_exposing_credentials() {
    let option = deserialize::<DhcpClientOption>(&row(&[("code", "225"), ("comment", "audit-option")])).unwrap();
    assert_eq!(option.comment.as_deref(), Some("audit-option"));

    let profile = deserialize::<HotspotUserProfile>(&row(&[
        ("name", "audit-hotspot"),
        ("address-pool", "audit-dhcp"),
        ("session-timeout", "1h"),
    ]))
    .unwrap();
    assert_eq!(profile.address_pool.as_deref(), Some("audit-dhcp"));
    assert!(profile.session_timeout.is_some());
    assert!(deserialize::<HotspotUserProfile>(&row(&[("session-timeout", "bad")])).is_err());

    let share = deserialize::<SmbShare>(&row(&[("valid-users", "audit-a,audit-b")])).unwrap();
    assert_eq!(share.valid_users, ["audit-a", "audit-b"]);

    let user = deserialize::<IpSmbUsers>(&row(&[
        ("name", "audit-smb-user"),
        ("comment", "audit-user"),
        ("password", "audit-secret"),
    ]))
    .unwrap();
    assert_eq!(user.comment.as_deref(), Some("audit-user"));
    assert_eq!(user.password.as_ref().unwrap().expose_secret(), "audit-secret");
    assert!(!format!("{user:?}").contains("audit-secret"));
    assert!(!serde_json::to_string(&user).unwrap().contains("audit-secret"));
}

#[test]
fn static_bridge_multicast_entry_has_typed_interface_and_comment() {
    let entry = deserialize::<BridgeMdb>(&row(&[
        ("bridge", "audit-bridge"),
        ("interface", "audit-eoip"),
        ("group", "239.1.1.1"),
        ("vid", "4090"),
        ("disabled", "true"),
        ("comment", "audit-static-mdb"),
    ]))
    .unwrap();
    assert_eq!(entry.interface.unwrap().as_str(), "audit-eoip");
    assert_eq!(entry.comment.as_deref(), Some("audit-static-mdb"));
    assert_eq!(entry.vid, Some(4090));
    assert!(deserialize::<BridgeMdb>(&row(&[("vid", "invalid")])).is_err());
}

#[test]
fn macsec_interface_reports_invalid_mac_until_initialized() {
    let interface = deserialize::<Interface>(&row(&[
        ("name", "audit-macsec"),
        ("type", "macsec"),
        ("mac-address", "(invalid)"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(interface.mac_address, Some(InterfaceMacAddress::Invalid));
    assert_eq!(interface.disabled, Some(true));
    assert_eq!(serde_json::to_value(&interface).unwrap()["mac-address"], "(invalid)");

    let valid = deserialize::<Interface>(&row(&[("mac-address", "02:00:00:00:00:01")])).unwrap();
    assert_eq!(
        valid.mac_address.unwrap().valid().unwrap().to_string(),
        "02:00:00:00:00:01"
    );
    assert!(deserialize::<Interface>(&row(&[("mac-address", "broken")])).is_err());
}

#[test]
fn bridge_filter_rows_decode_rule_state_and_counters() {
    let rule = deserialize::<BridgeFilter>(&row(&[
        (".id", "*1"),
        ("chain", "forward"),
        ("mac-protocol", "ip"),
        ("dst-address", "198.51.100.0/24"),
        ("action", "accept"),
        ("comment", "audit-bridge-filter"),
        ("disabled", "true"),
        ("dynamic", "false"),
        ("invalid", "false"),
        ("packets", "42"),
        ("bytes", "4096"),
    ]))
    .unwrap();
    assert_eq!(rule.chain.as_deref(), Some("forward"));
    assert_eq!(rule.disabled, Some(true));
    assert_eq!(rule.packets, Some(42));
    assert_eq!(rule.bytes, Some(4096));
    assert_eq!(rule.mac_protocol.as_deref(), Some("ip"));
    assert_eq!(rule.dst_address.unwrap().to_string(), "198.51.100.0/24");
    assert!(deserialize::<BridgeFilter>(&row(&[("dst-address", "198.51.100.0/33")])).is_err());
    assert!(deserialize::<BridgeFilter>(&row(&[("disabled", "maybe")])).is_err());
    assert!(deserialize::<BridgeFilter>(&row(&[("packets", "NaN")])).is_err());
}

#[test]
fn dns_record_variants_validate_addresses_ports_and_ttl() {
    let mx = deserialize::<DnsStaticEntry>(&row(&[
        (".id", "*1"),
        ("name", "audit.invalid"),
        ("type", "MX"),
        ("mx-exchange", "mail.audit.invalid"),
        ("mx-preference", "10"),
        ("ttl", "30m"),
        ("disabled", "false"),
    ]))
    .unwrap();
    assert_eq!(mx.mx_preference, Some(10));
    assert_eq!(mx.disabled, Some(false));
    assert!(mx.ttl.is_some());
    let ipv6 = deserialize::<DnsStaticEntry>(&row(&[("type", "AAAA"), ("address", "2001:db8::1")])).unwrap();
    assert!(ipv6.address.unwrap().is_ipv6());
    assert!(deserialize::<DnsStaticEntry>(&row(&[("srv-port", "65536")])).is_err());
    assert!(deserialize::<DnsStaticEntry>(&row(&[("address", "invalid")])).is_err());
}

#[test]
fn peers_and_instances_preserve_optional_version_fields() {
    let peer = deserialize::<IpsecPeer>(&row(&[
        ("address", "192.0.2.2/32"),
        ("local-address", "192.0.2.1"),
        ("passive", "true"),
        ("send-initial-contact", "false"),
    ]))
    .unwrap();
    assert_eq!(peer.passive, Some(true));
    assert_eq!(peer.send_initial_contact, Some(false));
    assert!(deserialize::<IpsecPeer>(&row(&[("address", "192.0.2.1/99")])).is_err());
    let instance = deserialize::<BgpInstance>(&row(&[
        ("as", "64512"),
        ("router-id", "192.0.2.1"),
        ("redistribute-static", "false"),
    ]))
    .unwrap();
    assert_eq!(instance.asn, Some(64512));
    assert_eq!(instance.redistribute_static, Some(false));
    assert!(instance.inactive.is_none());
    assert!(deserialize::<BgpInstance>(&row(&[("as", "4294967296")])).is_err());
}

#[test]
fn tunnel_rows_decode_numeric_boolean_and_domain_fields() {
    let tunnel = deserialize::<IpTunnel>(&row(&[
        ("name", "audit-gre"),
        ("mtu", "auto"),
        ("actual-mtu", "1476"),
        ("local-address", "192.0.2.1"),
        ("remote-address", "192.0.2.2"),
        ("allow-fast-path", "false"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(tunnel.actual_mtu, Some(1476));
    assert_eq!(tunnel.disabled, Some(true));
    let eoip =
        deserialize::<EoipInterface>(&row(&[("tunnel-id", "4090"), ("mac-address", "02:00:00:00:40:90")])).unwrap();
    assert_eq!(eoip.tunnel_id, Some(4090));
    let vxlan =
        deserialize::<VxlanInterface>(&row(&[("vni", "4090"), ("port", "4789"), ("learning", "true")])).unwrap();
    assert_eq!(vxlan.vni, Some(4090));
    assert_eq!(vxlan.learning, Some(true));
    assert!(deserialize::<IpTunnel>(&row(&[("running", "maybe")])).is_err());
    assert!(deserialize::<VxlanInterface>(&row(&[("port", "65536")])).is_err());
}

#[test]
fn signed_certificate_validity_has_typed_dates_and_durations() {
    for stamp in ["2026-10-01 12:00:00", "oct/01/2026 12:00:00"] {
        let certificate = deserialize::<Certificate>(&row(&[
            ("invalid-before", stamp),
            ("invalid-after", stamp),
            ("expires-after", "4w1d23h59m59s"),
            ("private-key", "true"),
            ("authority", "false"),
        ]))
        .unwrap();
        assert!(certificate.invalid_before.is_some());
        assert!(certificate.expires_after.is_some());
    }
    assert!(deserialize::<Certificate>(&row(&[("invalid-after", "not-a-date")])).is_err());
    assert!(deserialize::<Certificate>(&row(&[("expires-after", "not-a-duration")])).is_err());
}

#[test]
fn discovered_ip_settings_and_options_validate_wire_values() {
    let option = deserialize::<DhcpClientOption>(&row(&[
        (".id", "*1"),
        ("name", "hostname"),
        ("code", "12"),
        ("default", "true"),
    ]))
    .unwrap();
    assert_eq!(option.code, Some(12));
    assert_eq!(option.default, Some(true));
    assert!(deserialize::<DhcpClientOption>(&row(&[("code", "invalid")])).is_err());

    let cache = deserialize::<DnsCacheEntry>(&row(&[("ttl", "5m"), ("negative", "false")])).unwrap();
    assert_eq!(cache.negative, Some(false));
    assert!(deserialize::<DnsCacheEntry>(&row(&[("negative", "maybe")])).is_err());

    let mode = deserialize::<IpsecModeConfig>(&row(&[
        ("responder", "true"),
        ("default", "false"),
        ("use-responder-dns", "exclusively"),
        ("system-dns", "false"),
        ("address", "198.18.0.50"),
        ("address-prefix-length", "32"),
        ("address-pool", "audit-dhcp"),
        ("connection-mark", "audit_conn"),
        ("split-dns", "audit.invalid,other.audit.invalid"),
        ("split-include", "198.18.0.0/24,198.19.0.0/24"),
        ("src-address-list", "audit-nets"),
        ("static-dns", "192.0.2.53,192.0.2.54"),
    ]))
    .unwrap();
    assert_eq!(mode.responder, Some(true));
    assert_eq!(mode.use_responder_dns, Some(ResponderDnsMode::Exclusively));
    assert_eq!(mode.system_dns, Some(false));
    assert_eq!(
        mode.address,
        Some(IpsecModeAddress::Address("198.18.0.50".parse().unwrap()))
    );
    assert_eq!(mode.address_prefix_length, Some(32));
    assert_eq!(mode.address_pool.as_deref(), Some("audit-dhcp"));
    assert_eq!(mode.connection_mark.as_deref(), Some("audit_conn"));
    assert_eq!(mode.split_dns.len(), 2);
    assert_eq!(mode.split_dns[0], "audit.invalid");
    assert_eq!(mode.split_include.len(), 2);
    assert_eq!(mode.src_address_list.as_deref(), Some("audit-nets"));
    assert_eq!(mode.static_dns.len(), 2);
    let none = deserialize::<IpsecModeConfig>(&row(&[("address", "none")])).unwrap();
    assert_eq!(none.address, Some(IpsecModeAddress::None));
    assert_eq!(serde_json::to_value(IpsecModeAddress::None).unwrap(), "none");
    assert!(deserialize::<IpsecModeConfig>(&row(&[("address", "not-an-ip")])).is_err());
    assert!(deserialize::<IpsecModeConfig>(&row(&[("address-prefix-length", "invalid")])).is_err());
    assert!(deserialize::<IpsecModeConfig>(&row(&[("split-include", "not-a-prefix")])).is_err());
    assert!(deserialize::<IpsecModeConfig>(&row(&[("static-dns", "not-an-ip")])).is_err());
    assert!(deserialize::<IpsecModeConfig>(&row(&[("responder", "unknown")])).is_err());
    assert!(deserialize::<IpsecModeConfig>(&row(&[("system-dns", "unknown")])).is_err());

    let settings =
        deserialize::<IpsecSettings>(&row(&[("accounting", "true"), ("ddos-cookie-threshold", "500")])).unwrap();
    assert_eq!(settings.ddos_cookie_threshold, Some(500));
    assert!(deserialize::<IpsecSettings>(&row(&[("ddos-cookie-threshold", "broken")])).is_err());

    let profile = deserialize::<HotspotUserProfile>(&row(&[
        ("shared-users", "2"),
        ("idle-timeout", "none"),
        ("transparent-proxy", "false"),
    ]))
    .unwrap();
    assert_eq!(profile.shared_users, Some(2));
    assert_eq!(profile.idle_timeout, Some(RouterOsDurationOrNone::None));
    assert!(deserialize::<HotspotUserProfile>(&row(&[("idle-timeout", "bad")])).is_err());
}

#[test]
fn discovered_bridge_macsec_and_queue_rows_validate_fields() {
    let mdb = deserialize::<BridgeMdb>(&row(&[("vid", "4094"), ("dynamic", "true")])).unwrap();
    assert_eq!(mdb.vid, Some(4094));
    assert!(deserialize::<BridgeMdb>(&row(&[("vid", "invalid")])).is_err());

    let macsec = deserialize::<MacsecProfile>(&row(&[("server-priority", "16"), ("default", "true")])).unwrap();
    assert_eq!(macsec.server_priority, Some(16));
    assert!(deserialize::<MacsecProfile>(&row(&[("server-priority", "256")])).is_err());

    let queue = deserialize::<SimpleQueue>(&row(&[
        ("name", "audit-queue"),
        ("rate", "0/0"),
        ("total-bytes", "42"),
        ("disabled", "false"),
    ]))
    .unwrap();
    assert_eq!(queue.rate, Some(QueueDirectionNumbers { upload: 0, download: 0 }));
    assert_eq!(queue.total_bytes, Some(42));
    assert!(deserialize::<SimpleQueue>(&row(&[("total-bytes", "invalid")])).is_err());
    assert!(deserialize::<SimpleQueue>(&row(&[("rate", "one/two")])).is_err());
}

#[test]
fn discovery_skips_unscoped_link_local_ipv6() {
    let neighbor = deserialize::<Neighbor>(&row(&[("address", "fe80::1")])).unwrap();
    assert!(neighbor.management_address().is_none());
    let neighbor = deserialize::<Neighbor>(&row(&[("address", "2001:db8::1")])).unwrap();
    assert_eq!(neighbor.management_address(), neighbor.address);
}

#[test]
fn hardware_counters_decode_without_masking_unknown_fields() {
    use mikrotik_common::serde::deserialize_with_ignored;
    use mikrotik_types::api::interface::EthernetInterface;
    use mikrotik_types::api::interface::EthernetSwitch;
    use mikrotik_types::api::interface::EthernetSwitchPort;

    let values = row(&[
        ("rx-64", "41"),
        ("tx-queue7-packet", "1,2"),
        ("tx-rx-1024-max", "31"),
        ("future-counter", "4"),
    ]);
    let mut ignored = Vec::new();
    let device: EthernetInterface = deserialize_with_ignored(&values, |key| ignored.push(key.to_owned())).unwrap();
    assert_eq!(ignored, ["future-counter"]);
    assert_eq!(device.counters.rx_64, [41]);
    assert_eq!(device.counters.tx_queue7_packet, [1, 2]);
    assert_eq!(device.counters.tx_rx_1024_max, [31]);
    assert_eq!(
        deserialize::<EthernetSwitch>(&values).unwrap().counters,
        device.counters
    );
    assert_eq!(
        deserialize::<EthernetSwitchPort>(&values).unwrap().counters,
        device.counters
    );
    assert!(deserialize::<EthernetInterface>(&row(&[("rx-64", "bad")])).is_err());
}

#[test]
fn empty_route_and_package_fields_are_absent_but_malformed_addresses_fail() {
    use mikrotik_types::api::ip::Ipv6Route;
    use mikrotik_types::api::ip::Route;
    use mikrotik_types::api::routing::RoutingRoute;
    use mikrotik_types::api::system::Package;

    let fields = row(&[("pref-src", ""), ("gateway", ""), ("immediate-gw", "")]);
    assert!(deserialize::<Route>(&fields).unwrap().gateway.is_none());
    assert!(deserialize::<RoutingRoute>(&fields).unwrap().gateway.is_none());
    assert!(deserialize::<Route>(&fields).unwrap().pref_src.is_none());
    assert!(deserialize::<RoutingRoute>(&fields).unwrap().pref_src.is_none());
    assert!(deserialize::<Route>(&row(&[("pref-src", "bad")])).is_err());
    assert!(
        deserialize::<Ipv6Route>(&row(&[("gateway", "")]))
            .unwrap()
            .gateway
            .is_none()
    );
    assert!(
        deserialize::<Package>(&row(&[("version", "")]))
            .unwrap()
            .version
            .is_none()
    );
}

#[test]
fn tunnel_secrets_and_reset_scripts_stay_private() {
    use mikrotik_types::api::interface::IpTunnel;
    use mikrotik_types::api::system::RouterboardResetButton;

    let tunnel = deserialize::<IpTunnel>(&row(&[("ipsec-secret", "private-key")])).unwrap();
    let button = deserialize::<RouterboardResetButton>(&row(&[("on-event", "private-script")])).unwrap();
    assert!(!format!("{tunnel:?} {button:?}").contains("private-"));
    assert!(serde_json::to_value(tunnel).unwrap().get("ipsec-secret").is_none());
    assert!(serde_json::to_value(button).unwrap().get("on-event").is_none());
}

#[test]
fn non_utf8_comments_and_messages_preserve_readable_text() {
    use mikrotik_common::row::BinaryRow;
    use mikrotik_common::serde::deserialize_binary_with_ignored;
    use mikrotik_types::api::ip::FirewallRule;
    use mikrotik_types::api::ip::Route;
    use mikrotik_types::api::system::LogEntry;

    let bytes = b"port \xff - \xc2\xb5".to_vec();
    let fields = BinaryRow::from_attributes([("comment".into(), Some(bytes.clone()))]);
    let route: Route = deserialize_binary_with_ignored(&fields, |_| panic!()).unwrap();
    let rule: FirewallRule = deserialize_binary_with_ignored(&fields, |_| panic!()).unwrap();
    let fields = BinaryRow::from_attributes([("message".into(), Some(bytes))]);
    let log: LogEntry = deserialize_binary_with_ignored(&fields, |_| panic!()).unwrap();
    for text in [route.comment, rule.comment, log.message] {
        assert_eq!(text.as_deref(), Some(r"port \xff - µ"));
    }
}

#[test]
fn non_utf8_scripts_preserve_bytes_and_remain_private() {
    use mikrotik_common::row::BinaryRow;
    use mikrotik_common::serde::deserialize_binary_with_ignored;
    use mikrotik_types::api::ip::DhcpServer;
    use mikrotik_types::api::system::Script;

    let bytes = b"# private script\xff";
    let fields = BinaryRow::from_attributes([("source".into(), Some(bytes.to_vec()))]);
    let script: Script = deserialize_binary_with_ignored(&fields, |_| panic!()).unwrap();
    let fields = BinaryRow::from_attributes([("lease-script".into(), Some(bytes.to_vec()))]);
    let server: DhcpServer = deserialize_binary_with_ignored(&fields, |_| panic!()).unwrap();
    assert_eq!(script.source.as_ref().unwrap().expose_secret(), bytes);
    assert_eq!(server.lease_script.as_ref().unwrap().expose_secret(), bytes);
    assert!(!format!("{script:?} {server:?}").contains("private script"));
    assert!(serde_json::to_value(script).unwrap().get("source").is_none());
    assert!(serde_json::to_value(server).unwrap().get("lease-script").is_none());
}

#[test]
fn legacy_routing_filters_preserve_hosts_and_prefixes() {
    use mikrotik_types::api::routing::RoutingFilterV6;
    use mikrotik_types::api::service::MplsLdpAcceptFilter;
    use mikrotik_types::api::service::MplsLdpAdvertiseFilter;
    use mikrotik_types::primitives::ip::IpHostOrPrefix;

    for prefix in ["192.0.2.1", "192.0.2.0/24"] {
        let fields = row(&[("prefix", prefix)]);
        let route = deserialize::<RoutingFilterV6>(&fields).unwrap();
        let accept = deserialize::<MplsLdpAcceptFilter>(&fields).unwrap();
        let advertise = deserialize::<MplsLdpAdvertiseFilter>(&fields).unwrap();
        let expected = Some(prefix.parse::<IpHostOrPrefix>().unwrap());
        assert_eq!(route.prefix.map(|matcher| matcher.address), expected);
        assert_eq!(accept.prefix, expected);
        assert_eq!(advertise.prefix, expected);
    }

    let rule = deserialize::<RoutingFilterV6>(&row(&[("prefix", "!2001:db8::/32")])).unwrap();
    assert!(rule.prefix.as_ref().unwrap().negated);
    assert_eq!(serde_json::to_value(rule).unwrap()["prefix"], "!2001:db8::/32");
    assert!(deserialize::<RoutingFilterV6>(&row(&[("prefix", "!!192.0.2.1")])).is_err());
}

#[test]
fn legacy_reply_flag_and_unnegotiated_bandwidth_direction_decode() {
    use mikrotik_types::api::ip::FirewallConnection;
    use mikrotik_types::api::tool::BandwidthServerSession;
    use mikrotik_types::api::tool::BandwidthTestDirection;

    for key in ["seen reply", "seen-reply"] {
        let connection = deserialize::<FirewallConnection>(&row(&[(key, "false")])).unwrap();
        assert_eq!(connection.seen_reply, Some(false));
    }
    let session = deserialize::<BandwidthServerSession>(&row(&[("direction", "(unknown)")])).unwrap();
    assert_eq!(session.direction, Some(BandwidthTestDirection::Unknown));
}

#[test]
fn ipv6_firewall_and_link_scoped_ospf_attributes_are_consumed() {
    use mikrotik_common::serde::deserialize_with_ignored;
    use mikrotik_types::api::ip::Ipv6FirewallFilterRule;
    use mikrotik_types::api::ip::Ipv6FirewallRawRule;
    use mikrotik_types::api::routing::RoutingOspfLsa;

    let filter: Ipv6FirewallFilterRule =
        deserialize_with_ignored(&row(&[("src-port", "53,123"), ("hop-limit", "equal:1")]), |key| {
            panic!("unexpected field {key}")
        })
        .unwrap();
    assert_eq!(filter.src_port.as_deref(), Some("53,123"));

    let raw: Ipv6FirewallRawRule = deserialize_with_ignored(
        &row(&[("in-interface", "ether1"), ("log-prefix", ""), ("src-port", "123")]),
        |key| panic!("unexpected field {key}"),
    )
    .unwrap();
    assert_eq!(raw.in_interface.as_deref(), Some("ether1"));
    assert_eq!(raw.log_prefix.as_deref(), Some(""));
    assert_eq!(raw.src_port.as_deref(), Some("123"));

    let lsa: RoutingOspfLsa =
        deserialize_with_ignored(&row(&[("link", "ether1")]), |key| panic!("unexpected field {key}")).unwrap();
    assert_eq!(lsa.link.as_deref(), Some("ether1"));
}

#[test]
fn ipv6_forward_rule_preserves_both_interface_lists() {
    use mikrotik_common::serde::deserialize_with_ignored;
    use mikrotik_types::api::ip::Ipv6FirewallFilterRule;

    let fields = row(&[
        (".id", "*A"),
        ("action", "accept"),
        ("bytes", "0"),
        ("chain", "forward"),
        ("comment", "Example forward rule"),
        ("dynamic", "false"),
        ("in-interface-list", "inside"),
        ("invalid", "false"),
        ("out-interface-list", "outside"),
        ("packets", "0"),
    ]);
    let rule: Ipv6FirewallFilterRule =
        deserialize_with_ignored(&fields, |key| panic!("unexpected field {key}")).unwrap();
    assert_eq!(rule.in_interface_list.as_deref(), Some("inside"));
    assert_eq!(rule.out_interface_list.as_deref(), Some("outside"));
    let snapshot = serde_json::to_value(rule).unwrap();
    assert_eq!(snapshot["in-interface-list"], "inside");
    assert_eq!(snapshot["out-interface-list"], "outside");
}
