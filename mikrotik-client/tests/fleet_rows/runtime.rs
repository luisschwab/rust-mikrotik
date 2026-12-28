// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[tokio::test]
async fn health_sensor_rows_and_absent_legacy_fields_remain_supported() {
    let row = replay::<Health>(
        "/system/health/print",
        &[(".id", "*1"), ("name", "voltage"), ("type", "V"), ("value", "23.7")],
    )
    .await;
    assert_eq!(row.name.as_deref(), Some("voltage"));
    assert_eq!(row.value.as_deref(), Some("23.7"));
    assert_eq!(row.voltage, None);
}

#[tokio::test]
async fn scheduler_preserves_partial_and_full_timestamps() {
    for timestamp in [
        "00:05:00",
        "sep/16 00:05:00",
        "sep/16/2026 00:05:00",
        "2026-09-16 00:05:00",
    ] {
        let row = replay::<Scheduler>("/system/scheduler/print", &[("next-run", timestamp)]).await;
        assert_eq!(row.next_run.as_deref(), Some(timestamp));
    }
}

#[tokio::test]
async fn ntp_adjustment_preserves_negative_subsecond_values() {
    let row = replay::<NtpClient>("/system/ntp/client/print", &[("last-adjustment", "-15ms839us")]).await;
    assert_eq!(row.last_adjustment.as_deref(), Some("-15ms839us"));
}

#[tokio::test]
async fn malformed_known_physical_field_still_fails() {
    let (client, server) = mock_client(vec![b"=fan1-speed=broken".to_vec()]).await;
    let command = PrintCommand::all()
        .into_iter()
        .find(|command| command.as_path() == "/system/health/print")
        .unwrap();
    assert!(matches!(client.print::<Health>(command).await, Err(Error::Decode(_))));
    server.await.unwrap();
}

#[tokio::test]
async fn bgp_ttl_accepts_default_and_numeric_limits() {
    for (text, expected) in [
        ("default", BgpTtl::Default),
        ("1", BgpTtl::Hops(1)),
        ("255", BgpTtl::Hops(255)),
    ] {
        let row = replay::<BgpPeer>("/routing/bgp/peer/print", &[("ttl", text)]).await;
        assert_eq!(row.ttl, Some(expected));
    }
    for invalid in ["256", "-1", "invalid"] {
        assert!(invalid.parse::<BgpTtl>().is_err());
    }
}

#[tokio::test]
async fn hardware_switch_isolation_response() {
    let row = replay::<EthernetSwitchPortIsolation>(
        "/interface/ethernet/switch/port-isolation/print",
        &[
            (".nextid", "*4"),
            ("disabled", "false"),
            ("dynamic", "true"),
            ("forwarding-type", "bridged,routed"),
            ("port-profile", "29"),
            ("ports", "ether1,ether2,switch1-cpu"),
            ("protocol-type", "arp,nd,dhcpv4,dhcpv6,ripv1"),
            ("registration-status", "unknown"),
            ("traffic-type", "broadcast"),
            ("type", "dst"),
        ],
    )
    .await;
    assert_eq!(row.ports.len(), 3);
    assert_eq!(row.protocol_type.len(), 5);
}

#[tokio::test]
async fn additional_runtime_fields() {
    let row = replay::<BridgePort>(
        "/interface/bridge/port/print",
        &[
            ("designated-bridge", "0x8000.02:00:00:00:00:01"),
            ("designated-port-number", "24"),
        ],
    )
    .await;
    assert_eq!(row.designated_port_number, Some(24));
    let row = replay::<WireGuardPeer>("/interface/wireguard/peers/print", &[("responder", "true")]).await;
    assert_eq!(row.responder, Some(true));
    let row = replay::<DhcpLease>("/ip/dhcp-server/lease/print", &[("class-id", "udhcp 0.9.7")]).await;
    assert_eq!(row.class_id.as_deref(), Some("udhcp 0.9.7"));
    let row = replay::<DhcpServer>("/ip/dhcp-server/print", &[("bootp-support", "static")]).await;
    assert_eq!(row.bootp_support.as_deref(), Some("static"));
    let row = replay::<BgpTemplate>("/routing/bgp/template/print", &[("input.ignore-as-path-len", "true")]).await;
    assert_eq!(row.input_ignore_as_path_len, Some(true));
    let row = replay::<RoutingStatsStep>("/routing/stats/step/print", &[("sched", "1s140ms")]).await;
    assert_eq!(row.sched, Some("1s140ms".parse().unwrap()));
    let row = replay::<PppProfile>(
        "/ppp/profile/print",
        &[("on-up", ":log info example"), ("on-down", ":log info example")],
    )
    .await;
    assert!(row.on_up.is_some());
    assert!(row.on_down.is_some());
    let row = replay::<Health>(
        "/system/health/print",
        &[("fan-on-threshold", "40"), ("fan-switch", "on")],
    )
    .await;
    assert_eq!(row.fan_on_threshold, Some(40.0));
    assert_eq!(row.fan_switch.as_deref(), Some("on"));
}

#[tokio::test]
async fn legacy_bgp_route_attributes() {
    let row = replay::<Route>(
        "/ip/route/print",
        &[
            ("bgp", "true"),
            ("bgp-as-path", "64512,64513"),
            ("bgp-origin", "incomplete"),
            ("received-from", "example-peer"),
        ],
    )
    .await;
    assert_eq!(row.bgp, Some(true));
    assert_eq!(row.bgp_as_path.as_deref(), Some("64512,64513"));
    assert_eq!(row.bgp_origin, Some(BgpOrigin::Incomplete));
}

#[tokio::test]
async fn client_configuration_fields() {
    let row = replay::<WireGuardPeer>(
        "/interface/wireguard/peers/print",
        &[
            ("client-allowed-address", "0.0.0.0/0,::/0"),
            ("client-dns", "192.0.2.1"),
        ],
    )
    .await;
    assert_eq!(row.client_allowed_address.len(), 2);
    assert_eq!(row.client_dns.len(), 1);
    let row = replay::<DhcpClient>("/ip/dhcp-client/print", &[("primary-ntp", "192.0.2.1")]).await;
    assert!(row.primary_ntp.is_some());
    let row = replay::<DhcpServer>("/ip/dhcp-server/print", &[("comment", "example")]).await;
    assert_eq!(row.comment.as_deref(), Some("example"));
    let row = replay::<DhcpServerNetwork>("/ip/dhcp-server/network/print", &[("netmask", "24")]).await;
    assert_eq!(row.netmask, Some(24));
    let row = replay::<IpService>("/ip/service/print", &[("available-from", "192.0.2.0/24,2001:db8::/32")]).await;
    assert_eq!(row.available_from.len(), 2);
}

#[tokio::test]
async fn routing_and_firewall_runtime_fields() {
    let row = replay::<FirewallRule>(
        "/ip/firewall/filter/print",
        &[
            ("address-list", "example"),
            ("address-list-timeout", "none-dynamic"),
            ("connection-nat-state", "!dstnat"),
            ("dscp", "!46"),
            ("content", "example"),
        ],
    )
    .await;
    assert_eq!(row.address_list_timeout.as_deref(), Some("none-dynamic"));
    assert_eq!(row.dscp.map(|value| value.to_string()), Some("!46".to_owned()));
    assert_eq!(row.content.as_deref(), Some("example"));
    let row = replay::<Route>("/ip/route/print", &[("bgp-med", "41"), ("vpn", "true")]).await;
    assert_eq!(row.bgp_med, Some(41));
    let row = replay::<Ipv6Route>("/ipv6/route/print", &[("dhcp", "true"), ("vrf-interface", "lan")]).await;
    assert_eq!(row.dhcp, Some(true));
    let row = replay::<BgpConnection>(
        "/routing/bgp/connection/print",
        &[("input.filter", "example"), ("output.network", "example")],
    )
    .await;
    assert_eq!(row.input_filter.as_deref(), Some("example"));
    let row = replay::<BgpPeer>("/routing/bgp/peer/print", &[("max-prefix-limit", "30000")]).await;
    assert_eq!(row.max_prefix_limit, Some(30_000));
    let row = replay::<RoutingRoute>("/routing/route/print", &[("vpn", "true")]).await;
    assert_eq!(row.vpn, Some(true));
    for procid in ["0", "main"] {
        let row = replay::<RoutingStatsStep>("/routing/stats/step/print", &[("procid", procid)]).await;
        assert_eq!(row.procid.as_deref(), Some(procid));
    }
}

#[tokio::test]
async fn discovery_and_board_diagnostics() {
    let row = replay::<Ipv6NeighborDiscovery>("/ipv6/nd/print", &[(".about", "re-apply dns config")]).await;
    assert!(row.about.is_some());
    let row =
        replay::<NeighborDiscoverySettings>("/ip/neighbor/discovery-settings/print", &[("lldp-dcbx", "true")]).await;
    assert_eq!(row.lldp_dcbx, Some(true));
    let row = replay::<RouterboardSettings>(
        "/system/routerboard/settings/print",
        &[(".about", "cpu not running at default frequency")],
    )
    .await;
    assert!(row.about.is_some());
    let row = replay::<SshKey>("/user/ssh-keys/print", &[("key-type", "ed25519")]).await;
    assert_eq!(row.key_type.as_deref(), Some("ed25519"));
}

#[tokio::test]
async fn bgp_prefix_limit_restart_policy() {
    for text in ["infinity", "1m"] {
        let row = replay::<BgpPeer>("/routing/bgp/peer/print", &[("max-prefix-restart-time", text)]).await;
        assert_eq!(row.max_prefix_restart_time, Some(text.parse().unwrap()));
    }
}

#[tokio::test]
async fn firewall_rejection_and_negated_priority_are_supported() {
    let row = replay::<FirewallRule>(
        "/ip/firewall/filter/print",
        &[("action", "reject"), ("reject-with", "icmp-port-unreachable")],
    )
    .await;
    assert_eq!(row.reject_with.as_deref(), Some("icmp-port-unreachable"));
    let row = replay::<FirewallRule>("/ip/firewall/mangle/print", &[("priority", "!7"), ("action", "accept")]).await;
    assert_eq!(row.priority.map(|value| value.to_string()), Some("!7".to_owned()));
}

#[tokio::test]
async fn wireguard_peer_private_key_variants() {
    use mikrotik_types::primitives::wireguard::WireGuardPrivateKeyValue;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=";
    for value in ["<redacted>", "(hidden)", "*****", KEY, ""] {
        let row = replay::<WireGuardPeer>(
            "/interface/wireguard/peers/print",
            &[
                (".id", "*2A"),
                ("interface", "wg-test"),
                ("allowed-address", "0.0.0.0/0"),
                ("private-key", value),
                ("responder", "true"),
                ("last-handshake", "1m14s"),
            ],
        )
        .await;
        match &row.private_key {
            Some(WireGuardPrivateKeyValue::ClearText(key)) => {
                let mut expected = [0; 32];
                expected[31] = 64;
                assert_eq!(key.expose_secret(), &expected);
                assert_eq!(value, KEY);
            }
            Some(WireGuardPrivateKeyValue::Redacted) => assert!(value != KEY && !value.is_empty()),
            None => assert!(value.is_empty()),
        }
        assert!(!format!("{row:?}").contains(KEY));
    }
}

#[tokio::test]
async fn firewall_layer7_protocol_response() {
    let row = replay::<FirewallRule>(
        "/ip/firewall/filter/print",
        &[
            (".id", "*9"),
            ("action", "drop"),
            ("chain", "input"),
            ("dst-port", "500"),
            ("protocol", "udp"),
            ("layer7-protocol", "CVE-2023-28771"),
        ],
    )
    .await;
    assert_eq!(row.layer7_protocol.as_deref(), Some("CVE-2023-28771"));
}

#[tokio::test]
async fn firewall_port_scan_detection_responses() {
    for (path, value, threshold, high_weight) in [
        ("/ip/firewall/filter/print", "12,3s,3,1", 12, 1),
        ("/ip/firewall/raw/print", "21,3s,3,3", 21, 3),
    ] {
        let row = replay::<FirewallRule>(path, &[("psd", value), ("action", "drop")]).await;
        let psd = row.psd.unwrap();
        assert_eq!(psd.weight_threshold, threshold);
        assert_eq!(psd.delay_threshold, "3s".parse().unwrap());
        assert_eq!(psd.low_port_weight, 3);
        assert_eq!(psd.high_port_weight, high_weight);
    }
}

#[tokio::test]
async fn blackhole_route_response() {
    use mikrotik_types::primitives::routing::RouteType;
    let row = replay::<Route>(
        "/ip/route/print",
        &[
            (".id", "*2"),
            ("active", "true"),
            ("blackhole", "true"),
            ("disabled", "false"),
            ("distance", "1"),
            ("dst-address", "192.0.2.1/32"),
            ("static", "true"),
            ("type", "blackhole"),
        ],
    )
    .await;
    assert_eq!(row.blackhole, Some(true));
    assert_eq!(row.route_type, Some(RouteType::Blackhole));
}

#[tokio::test]
async fn romon_port_device_mode_diagnostic() {
    let diagnostic = "inactivated, not allowed by device-mode";
    let row = replay::<RomonPort>(
        "/tool/romon/port/print",
        &[
            (".about", diagnostic),
            (".id", "*1"),
            ("cost", "100"),
            ("default", "true"),
            ("disabled", "false"),
            ("dynamic", "false"),
            ("forbid", "false"),
            ("interface", "all"),
        ],
    )
    .await;
    assert_eq!(row.about.as_deref(), Some(diagnostic));
    assert_eq!(row.cost, Some(100));
    assert_eq!(row.default, Some(true));
    assert_eq!(row.disabled, Some(false));
    let row = replay::<RomonPort>("/tool/romon/port/print", &[("interface", "all")]).await;
    assert!(row.about.is_none());
}
