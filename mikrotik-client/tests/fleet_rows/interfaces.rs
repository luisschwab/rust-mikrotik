// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[tokio::test]
async fn bridge_physical_response() {
    let row = replay::<Bridge>("/interface/bridge/print", &[("add-dhcp-option82", "false")]).await;
    assert!(row.add_dhcp_option82.is_some());
}

#[tokio::test]
async fn captured_chr_bandwidth_session_uses_the_typed_print_endpoint() {
    let row = replay::<BandwidthServerSession>(
        "/tool/bandwidth-server/session/print",
        &[
            (".id", "*1"),
            ("client", "::ffff:192.0.2.1"),
            ("user", "audit-bandwidth"),
            ("protocol", "udp"),
            ("direction", "both"),
            ("random-data", "false"),
            ("tcp-connection-count", "1"),
            ("local-tx-speed", "100000"),
            ("remote-tx-speed", "100000"),
            ("rx-10-second-average", "82432"),
            ("rx-current", "82432"),
            ("rx-total-average", "82432"),
            ("tx-10-second-average", "82432"),
            ("tx-current", "82432"),
            ("tx-total-average", "82432"),
            ("lost-packets", "0"),
            ("tx-size", "1500"),
        ],
    )
    .await;
    assert_eq!(row.protocol, Some(BandwidthTestProtocol::Udp));
    assert_eq!(row.client, Some("::ffff:192.0.2.1".parse().unwrap()));
    assert_eq!(row.tx_size, Some(1500));
    assert_eq!(row.rx_current, Some(82432));
}

#[tokio::test]
async fn captured_chr_traffic_port_statistics_use_the_typed_endpoint() {
    let row = replay::<TrafficGeneratorStatistics>(
        "/tool/traffic-generator/stats/port/print",
        &[
            (".id", "*4"),
            ("jitter", "1.57ms"),
            ("lat-avg", "1.13ms"),
            ("lat-max", "1.95ms"),
            ("lat-min", "382.us"),
            ("lost-byte", "-280"),
            ("lost-packet", "0"),
            ("lost-rate", "2240"),
            ("lost-ratio", "   0.000%"),
            ("port", "audit-runtime:ether2"),
            ("rx-bad-csum", "0"),
            ("rx-byte", "1560"),
            ("rx-ooo", "0"),
            ("rx-packet", "10"),
            ("rx-rate", "12480"),
            ("rx-unk-byte", "0"),
            ("rx-unk-packet", "0"),
            ("rx-unk-rate", "0"),
            ("seq", "1"),
            ("tx-byte", "1280"),
            ("tx-packet", "10"),
            ("tx-rate", "10240"),
        ],
    )
    .await;
    assert_eq!(row.tx_packet, Some(10));
    assert_eq!(row.lost_byte, Some(-280));
    assert!(row.seq.is_some());
    assert!(row.lost_ratio.is_some());
    assert!(row.lat_min.is_some());
}

#[tokio::test]
async fn captured_chr_traffic_stream_statistics_use_the_typed_endpoint() {
    let row = replay::<TrafficGeneratorStatistics>(
        "/tool/traffic-generator/stats/stream/print",
        &[
            (".id", "*1"),
            ("id", "1"),
            ("jitter", "1.57ms"),
            ("lat-avg", "1.13ms"),
            ("lat-max", "1.95ms"),
            ("lat-min", "382.us"),
            ("lost-byte", "-280"),
            ("lost-packet", "0"),
            ("lost-rate", "2240"),
            ("lost-ratio", "   0.000%"),
            ("rx-bad-csum", "0"),
            ("rx-byte", "1560"),
            ("rx-ooo", "0"),
            ("rx-packet", "10"),
            ("rx-rate", "12480"),
            ("seq", "1"),
            ("tx-byte", "1280"),
            ("tx-packet", "10"),
            ("tx-rate", "10240"),
        ],
    )
    .await;
    assert_eq!(row.tx_packet, Some(10));
    assert_eq!(row.lost_byte, Some(-280));
    assert!(row.seq.is_some());
    assert!(row.lost_ratio.is_some());
    assert!(row.lat_min.is_some());
}

#[tokio::test]
async fn captured_chr_traffic_raw_statistics_use_the_typed_endpoint() {
    let row = replay::<TrafficGeneratorStatistics>(
        "/tool/traffic-generator/stats/raw/print",
        &[
            (".id", "*4"),
            ("id", "1"),
            ("jitter", "1.57ms"),
            ("lat-avg", "1.13ms"),
            ("lat-max", "1.95ms"),
            ("lat-min", "382.us"),
            ("lost-byte", "-280"),
            ("lost-packet", "0"),
            ("lost-rate", "2240"),
            ("lost-ratio", "   0.000%"),
            ("port", "audit-runtime:ether2"),
            ("rx-bad-csum", "0"),
            ("rx-byte", "1560"),
            ("rx-ooo", "0"),
            ("rx-packet", "10"),
            ("rx-rate", "12480"),
            ("seq", "1"),
            ("tx-byte", "1280"),
            ("tx-packet", "10"),
            ("tx-rate", "10240"),
        ],
    )
    .await;
    assert_eq!(row.tx_packet, Some(10));
    assert_eq!(row.lost_byte, Some(-280));
    assert!(row.seq.is_some());
    assert!(row.lost_ratio.is_some());
    assert!(row.lat_min.is_some());
}

#[tokio::test]
async fn ethernet_link_settings_and_grouped_counters_use_strict_binary_decoding() {
    let row = replay::<EthernetInterface>(
        "/interface/ethernet/print",
        &[
            (".id", "*1"),
            ("name", "ether1"),
            ("speed", "10Gbps"),
            ("full-duplex", "true"),
            ("disable-running-check", "false"),
            ("cable-settings", "default"),
            ("driver-rx-byte", "1,2"),
            ("driver-tx-packet", "3,4"),
            ("rx-bytes", "5,6"),
        ],
    )
    .await;
    assert_eq!(row.speed.as_deref(), Some("10Gbps"));
    assert_eq!(row.full_duplex, Some(true));
    assert_eq!(row.disable_running_check, Some(false));
    assert_eq!(row.counters.driver_rx_byte, [1, 2]);
    assert_eq!(row.counters.driver_tx_packet, [3, 4]);
    assert_eq!(row.counters.rx_bytes, [5, 6]);
}

#[test]
fn grouped_ethernet_counters_do_not_hide_unknown_response_fields() {
    fn rejects<T: DeserializeOwned>(command: &str) {
        let row = Row::from([
            (".id".to_owned(), "*1".to_owned()),
            ("rx-bytes".to_owned(), "1,2".to_owned()),
            ("new-ethernet-field".to_owned(), "unexpected".to_owned()),
        ]);
        assert!(
            matches!(Client::decode_rows::<T>(command, &[row]), Err(Error::Decode(_))),
            "{command}"
        );
    }
    rejects::<EthernetInterface>("/interface/ethernet/print");
    rejects::<EthernetSwitch>("/interface/ethernet/switch/print");
    rejects::<EthernetSwitchPort>("/interface/ethernet/switch/port/print");
}

#[tokio::test]
async fn bridge_host_physical_response() {
    let row = replay::<BridgeHost>("/interface/bridge/host/print", &[("age", "56m42s"), ("mlag", "false")]).await;
    assert!(row.age.is_some());
}

#[tokio::test]
async fn bridge_port_physical_response() {
    let row = replay::<BridgePort>(
        "/interface/bridge/port/print",
        &[
            (".nextid", "*11"),
            ("actual-path-cost", "20000"),
            ("debug-info", " role:Designated (Disabled) pathcost 20000 20000\n"),
            ("designated-bridge-id", "example"),
            ("designated-cost", "20"),
            ("designated-port-id", "example"),
            ("discard-transitions", "3"),
            ("forward-transitions", "4"),
            ("hw-offload-group", "example"),
            ("internal-path-cost", "10"),
            ("last-topology-change", "1w5d14h11m18s"),
            ("managed", "false"),
            ("path-cost", "10"),
            ("port-id", "example"),
            ("root-path-cost", "30"),
            ("rx-bpdu", "11467796"),
            ("rx-tc", "3454"),
            ("topology-changes", "107"),
            ("trusted-dhcpv6", "false"),
            ("trusted-ra", "false"),
            ("tx-bpdu", "184"),
            ("tx-tc", "172"),
        ],
    )
    .await;
    assert_eq!(row.actual_path_cost, Some(20000));
    assert_eq!(row.path_cost, Some(10));
}

#[tokio::test]
async fn bridge_vlan_physical_response() {
    let row = replay::<BridgeVlan>("/interface/bridge/vlan/print", &[(".about", "Example diagnostic")]).await;
    assert!(row.about.is_some());
}

#[tokio::test]
async fn interface_list_physical_response() {
    let row = replay::<InterfaceList>("/interface/list/print", &[("exclude", "example")]).await;
    assert!(!row.exclude.is_empty());
}

#[tokio::test]
async fn wireless_registration_physical_response() {
    let row = replay::<WirelessRegistration>(
        "/interface/wireless/registration-table/print",
        &[
            ("ap", "false"),
            ("bridge", "true"),
            ("bytes", "19007,245238"),
            ("compression", "false"),
            ("distance", "19"),
            ("encryption", "example"),
            ("frame-bytes", "19358,245238"),
            ("frames", "105,203"),
            ("framing-limit", "2300"),
            ("framing-mode", "example"),
            ("group-encryption", "example"),
            ("hw-frame-bytes", "492146468532,3014678375241"),
            ("hw-frames", "2407829372,9580882565"),
            ("last-ip", "192.0.2.1"),
            ("management-protection", "false"),
            ("nstreme", "true"),
            ("nstreme-plus", "true"),
            ("p-throughput", "270889"),
            ("packets", "204,203"),
            ("radio-name", "example"),
            ("routeros-version", "7.1.5"),
            ("rx-ccq", "63"),
            ("signal-strength-ch0", "-88"),
            ("signal-strength-ch1", "-67"),
            ("signal-to-noise", "29"),
            ("strength-at-rates", "-72@6Mbps 0ms,-72@9Mbps 1w5d3h55m15s650ms,-72@12Mbps 1w4d22h17m4s320ms,-76@18Mbps 1w1d7h2m57s780ms,-72@24Mbps 1w4d21h14m56s940ms,-73@36Mbps 2d1m3s590ms,-73@48Mbps 1s120ms,-75@54Mbps 540ms,-73@HT20-0 1w4d21h14m54s860ms,-74@HT20-1 10h16m49s940ms,-70@HT20-2 3h4m35s460ms,-73@HT20-3 520ms,-71@HT20-4 540ms,-74@HT20-5 540ms,-74@HT20-6 2m9s20ms,-75@HT20-7 3w2d1h17m17s910ms,-73@HT40-0 50ms,-73@HT40-1 40ms,-75@HT40-2 1d23h43m28s590ms,-73@HT40-3 230ms,-74@HT40-4 40ms,-74@HT40-5 25m21s670ms"),
            ("tdma-retx", "39"),
            ("tdma-rx-size", "496"),
            ("tdma-timing-offset", "124"),
            ("tdma-tx-size", "496"),
            ("tdma-winfull", "0"),
            ("tx-ccq", "38"),
            ("tx-frames-timed-out", "0"),
            ("tx-rate-set", "example"),
            ("tx-signal-strength", "-71"),
            ("tx-signal-strength-ch0", "-73"),
            ("tx-signal-strength-ch1", "-71"),
            ("wds", "false"),
            ("wmm-enabled", "true"),
        ],
    ).await;
    assert!(row.ap.is_some());
}

#[tokio::test]
async fn wireless_security_profile_physical_response() {
    let row = replay::<WirelessSecurityProfile>(
        "/interface/wireless/security-profiles/print",
        &[
            ("wpa-pre-shared-key", "example-secret"),
            ("wpa2-pre-shared-key", "example-secret"),
        ],
    )
    .await;
    assert!(row.wpa_pre_shared_key.is_some());
}
