// SPDX-License-Identifier: MIT OR Apache-2.0

//! Successful MAC and ARP replies captured across an owned virtual link.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::primitives::PingHost;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    kind: String,
    rows: Vec<Row>,
}
#[test]
fn successful_mac_and_arp_probes_return_a_mac_host_on_both_chr_heads() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-peer-ping.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        assert_eq!(capture.command, "/ping");
        assert_eq!(capture.rows.len(), 3);
        for (index, raw) in capture.rows.iter().enumerate() {
            let mut ignored = Vec::new();
            let reply: PingResult = deserialize_with_ignored(raw, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unknown ping fields: {ignored:?}");
            assert!(matches!(reply.host, Some(PingHost::Mac(_))));
            assert_eq!(reply.host.unwrap().to_string(), "02:52:00:01:00:02");
            assert_eq!(reply.seq, Some(index as u64));
            assert_eq!(reply.sent, Some(index as u64 + 1));
            assert_eq!(reply.received, reply.sent);
            assert_eq!(reply.packet_loss.as_ref().unwrap().as_percent(), 0.0);
            assert!(reply.time.is_some());
            assert!(reply.ttl.is_none());
            if capture.kind == "mac" {
                assert_eq!(reply.size, Some(70));
            } else {
                assert_eq!(capture.kind, "arp");
                assert!(reply.size.is_none());
            }
            assert_eq!(
                serde_json::from_value::<PingResult>(serde_json::to_value(&reply).unwrap()).unwrap(),
                reply
            );
        }
    }
}
#[test]
fn ping_hosts_preserve_address_families_and_reject_invalid_response_values() {
    for wire in ["192.0.2.2", "2001:db8::2", "02:52:00:01:00:02"] {
        let host: PingHost = wire.parse().unwrap();
        assert_eq!(host.to_string(), wire);
        assert_eq!(
            serde_json::from_str::<PingHost>(&serde_json::to_string(&host).unwrap()).unwrap(),
            host
        );
    }
    for invalid in ["router.example", "", "02:52:00:01:00", "192.0.2.999"] {
        assert!(invalid.parse::<PingHost>().is_err());
        let raw = Row::from([("host".to_owned(), invalid.to_owned())]);
        if !invalid.is_empty() {
            assert!(mikrotik_types::deserialize::<PingResult>(&raw).is_err());
        }
    }
}
