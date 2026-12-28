// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[tokio::test]
async fn successful_mac_and_arp_ping_binary_replies_keep_the_mac_responder() {
    for size in [Some("70"), None] {
        let mut fields = vec![
            ("host", "02:52:00:01:00:02"),
            ("seq", "2"),
            ("sent", "3"),
            ("received", "3"),
            ("packet-loss", "0"),
            ("time", "1ms360us"),
            ("avg-rtt", "1ms360us"),
            ("min-rtt", "1ms360us"),
            ("max-rtt", "1ms360us"),
        ];
        if let Some(size) = size {
            fields.push(("size", size));
        }
        let words = fields
            .iter()
            .map(|(key, value)| format!("={key}={value}").into_bytes())
            .collect();
        let (client, server) = mock_client(words).await;
        let mut replies = client.call_typed::<PingResult>("/ping", &[]).await.unwrap();
        server.await.unwrap();
        assert_eq!(replies.len(), 1);
        let reply = replies.remove(0);
        assert!(matches!(reply.host, Some(PingHost::Mac(_))));
        assert_eq!(reply.host.unwrap().to_string(), "02:52:00:01:00:02");
        assert_eq!(reply.received, Some(3));
        assert!(reply.time.is_some());
        assert!(reply.ttl.is_none());
    }
    let raw = [
        Row::new(),
        Row::from([("host".to_owned(), "bad-response-host".to_owned())]),
    ];
    let Error::Decode(error) = Client::decode_rows::<PingResult>("/ping", &raw).unwrap_err() else {
        panic!("malformed ping host did not retain its structured failure");
    };
    assert_eq!(error.command(), "/ping");
    assert_eq!(error.row_index(), 1);
}

#[tokio::test]
async fn active_bgp_session_decodes_its_origination_address_list() {
    let session = replay::<BgpSession>(
        "/routing/bgp/session/print",
        &[
            (".id", "*2800001"),
            ("established", "true"),
            ("instance", "audit-live-bgp"),
            ("local.address", "192.0.2.1"),
            ("remote.address", "192.0.2.2"),
            ("output.network", "audit-bgp-originate"),
            ("remote.messages", "1"),
        ],
    )
    .await;
    assert_eq!(session.established, Some(true));
    assert_eq!(
        session.output_network.as_ref().map(FirewallAddressListName::as_str),
        Some("audit-bgp-originate")
    );
    assert_eq!(session.remote_messages, Some(1));
}

#[tokio::test]
async fn advertised_bgp_prefix_decodes_numeric_origin_and_preserves_endpoint_failure_context() {
    let row = replay::<BgpAdvertisement>(
        "/routing/bgp/advertisements/print",
        &[
            ("afi", "ip"),
            ("as-path", "sequence 65001"),
            ("dst", "198.51.100.0/24"),
            ("nexthop", "192.0.2.1"),
            ("origin", "0"),
            ("peer", "audit-live-peer-1"),
        ],
    )
    .await;
    assert_eq!(row.origin, Some(BgpOrigin::Igp));
    assert!(row.id.is_none());
    assert_eq!(row.prefix.unwrap().to_string(), "198.51.100.0/24");
    let raw = [Row::from([("nexthop".to_owned(), "invalid-hop".to_owned())])];
    let Error::Decode(error) =
        Client::decode_rows::<BgpAdvertisement>("/routing/bgp/advertisements/print", &raw).unwrap_err()
    else {
        panic!("malformed advertisement did not retain its structured failure");
    };
    assert_eq!(error.command(), "/routing/bgp/advertisements/print");
    assert_eq!(error.row_index(), 0);
}

#[tokio::test]
async fn bound_dhcp_client_decodes_received_secondary_ntp_and_status() {
    let row = replay::<DhcpClient>(
        "/ip/dhcp-client/print",
        &[
            (".id", "*2"),
            ("interface", "ether2"),
            ("status", "bound"),
            ("address", "198.51.100.20/24"),
            ("primary-ntp", "198.51.100.1"),
            ("secondary-ntp", "198.51.100.2"),
        ],
    )
    .await;
    assert_eq!(row.status, Some(DhcpClientStatus::Bound));
    assert_eq!(row.secondary_ntp.unwrap().to_string(), "198.51.100.2");
    let raw = [Row::from([("secondary-ntp".to_owned(), "not-an-address".to_owned())])];
    let Error::Decode(error) = Client::decode_rows::<DhcpClient>("/ip/dhcp-client/print", &raw).unwrap_err() else {
        panic!("malformed secondary NTP server did not retain its structured failure");
    };
    assert_eq!(error.command(), "/ip/dhcp-client/print");
    assert_eq!(error.row_index(), 0);
}

#[test]
fn protocol_keys_stay_redacted_when_another_field_fails_decoding() {
    let secret = "synthetic-protocol-authentication-key";
    for (command, key) in [
        ("/ip/dhcp-client/print", "reconfigure-key"),
        ("/routing/bgp/peer/print", "tcp-md5-key"),
    ] {
        let row = Row::from([
            (key.to_owned(), secret.to_owned()),
            (".id".to_owned(), "invalid-row-id".to_owned()),
        ]);
        let error = if command == "/ip/dhcp-client/print" {
            Client::decode_rows::<DhcpClient>(command, &[row]).unwrap_err()
        } else {
            Client::decode_rows::<BgpPeer>(command, &[row]).unwrap_err()
        };
        assert!(!format!("{error:?}").contains(secret));
        assert!(!error.to_string().contains(secret));
        let Error::Decode(error) = error else {
            panic!("expected structured row failure");
        };
        assert_eq!(error.command(), command);
        assert_eq!(error.row()[key], "<redacted>");
    }
}

#[tokio::test]
async fn delegated_dhcpv6_prefix_decodes_over_binary_api_and_retains_bad_row_context() {
    let row = replay::<Ipv6DhcpClient>(
        "/ipv6/dhcp-client/print",
        &[
            (".id", "*1"),
            ("interface", "ether2"),
            ("duid", "0x00030001025200000000"),
            ("status", "bound"),
            ("prefix", "2001:db8:600::/64, 1m51s"),
            ("reconfigure-key", "synthetic-key"),
            ("reconfigure-last-counter", "1"),
        ],
    )
    .await;
    assert_eq!(row.status, Some(DhcpClientStatus::Bound));
    assert_eq!(row.prefix.unwrap().prefix().as_str(), "2001:db8:600::/64");
    assert_eq!(row.reconfigure_last_counter, Some(1));
    let raw = [
        Row::new(),
        Row::from([
            ("prefix".to_owned(), "2001:db8::/64, bad-lifetime".to_owned()),
            ("reconfigure-key".to_owned(), "synthetic-private-key".to_owned()),
        ]),
    ];
    let Error::Decode(error) = Client::decode_rows::<Ipv6DhcpClient>("/ipv6/dhcp-client/print", &raw).unwrap_err()
    else {
        panic!("expected structured prefix decoding failure");
    };
    assert_eq!(error.command(), "/ipv6/dhcp-client/print");
    assert_eq!(error.row_index(), 1);
    assert_eq!(error.row()["reconfigure-key"], "<redacted>");
    assert!(!format!("{error:?}").contains("synthetic-private-key"));
}

#[tokio::test]
async fn captured_ipv6_transport_endpoint_decodes_and_failed_payload_stays_private() {
    let packet = replay::<SnifferPacket>(
        "/tool/sniffer/packet/print",
        &[
            (".id", "*1"),
            ("ip-protocol", "udp"),
            ("src-address", "fe80::52:ff:fe00:2:546"),
            ("dst-address", "ff02::1:2:547"),
            ("time", "0.744"),
            ("data", "synthetic-private-payload"),
        ],
    )
    .await;
    assert_eq!(
        packet
            .src_address
            .unwrap()
            .resolve(SnifferIpv6EndpointFormat::InlinePort)
            .unwrap()
            .address()
            .to_string(),
        "fe80::52:ff:fe00:2"
    );
    assert_eq!(
        packet
            .dst_address
            .unwrap()
            .resolve(SnifferIpv6EndpointFormat::InlinePort)
            .unwrap()
            .port(),
        Some(547)
    );
    let raw = [Row::from([
        ("time".to_owned(), "invalid-time".to_owned()),
        ("data".to_owned(), "synthetic-private-payload".to_owned()),
    ])];
    let Error::Decode(error) = Client::decode_rows::<SnifferPacket>("/tool/sniffer/packet/print", &raw).unwrap_err()
    else {
        panic!("expected structured packet decoding failure");
    };
    assert_eq!(error.command(), "/tool/sniffer/packet/print");
    assert_eq!(error.row_index(), 0);
    assert_eq!(error.row()["data"], "<redacted>");
    assert!(!format!("{error:?}").contains("synthetic-private-payload"));
}

#[tokio::test]
async fn quick_snapshot_binary_response_and_decode_failure_preserve_command_context() {
    let attributes = [
        (".section", "2"),
        ("num", "1"),
        ("dir", "<-"),
        ("protocol", "ip:tcp"),
        ("src-address", "192.0.2.1:41040"),
        ("dst-address", "192.0.2.2:2000 (btserv)"),
        ("time", "0.008"),
    ]
    .into_iter()
    .map(|(key, value)| format!("={key}={value}").into_bytes())
    .collect();
    let (client, server) = mock_client(attributes).await;
    let raw = client.call("/tool/sniffer/quick", &[]).await.unwrap();
    server.await.unwrap();
    let mut rows = Client::decode_rows::<SnifferQuickPacket>("/tool/sniffer/quick", &raw).unwrap();
    assert_eq!(rows.len(), 1);
    let row = rows.remove(0);
    assert_eq!(row.section, Some(2));
    assert_eq!(row.num, Some(1));
    assert_eq!(row.direction, Some(SnifferDirection::Rx));
    assert_eq!(row.protocol, Some(SnifferQuickProtocol::Ipv4Tcp));
    let raw = [Row::from([
        ("time".to_owned(), "invalid-time".to_owned()),
        ("data".to_owned(), "synthetic-private-quick-payload".to_owned()),
    ])];
    let Error::Decode(error) = Client::decode_rows::<SnifferQuickPacket>("/tool/sniffer/quick", &raw).unwrap_err()
    else {
        panic!("expected structured quick decoding failure");
    };
    assert_eq!(error.command(), "/tool/sniffer/quick");
    assert_eq!(error.row()["data"], "<redacted>");
    assert!(!format!("{error:?}").contains("synthetic-private-quick-payload"));
}
