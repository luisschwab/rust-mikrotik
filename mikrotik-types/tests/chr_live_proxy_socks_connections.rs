// SPDX-License-Identifier: MIT OR Apache-2.0

//! Populated runtime rows captured through an owned local upstream service.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::ip::ProxyConnection;
use mikrotik_types::api::ip::ProxyConnectionState;
use mikrotik_types::api::ip::SocksConnection;
use mikrotik_types::primitives::SocksConnectionType;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

#[test]
fn live_proxy_and_socks_rows_retain_every_field_on_both_chr_heads() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-live-proxy-socks-connections.json")).unwrap();
    let mut proxy = 0;
    let mut socks = 0;
    for capture in captures {
        assert!(matches!(capture.version.as_str(), "7.24.5" | "6.49.22"));
        for raw in capture.rows {
            let mut ignored = Vec::new();
            if capture.command == "/ip/proxy/connections/print" {
                let row: ProxyConnection =
                    deserialize_with_ignored(&raw, |field| ignored.push(field.to_owned())).unwrap();
                assert!(ignored.is_empty(), "unknown proxy fields: {ignored:?}");
                assert!(row.id.is_some());
                assert_eq!(row.last_protocol.as_deref(), Some("HTTP/1.1"));
                assert!(matches!(
                    row.state,
                    Some(ProxyConnectionState::RxBody | ProxyConnectionState::TxBody)
                ));
                assert_ne!(row.client, row.server);
                assert!(row.tx_bytes.unwrap() > 0);
                assert!(row.rx_bytes.unwrap() > 0);
                proxy += 1;
            } else if capture.command == "/ip/socks/connections/print" {
                let row: SocksConnection =
                    deserialize_with_ignored(&raw, |field| ignored.push(field.to_owned())).unwrap();
                assert!(ignored.is_empty(), "unknown SOCKS fields: {ignored:?}");
                assert!(row.id.is_some());
                assert_eq!(row.connection_type, Some(SocksConnectionType::Out));
                let source = row.src_address.unwrap();
                let destination = row.dst_address.unwrap();
                assert_eq!(source.as_str(), raw["src-address"]);
                assert_eq!(destination.as_str(), raw["dst-address"]);
                assert!(source.port().unwrap() > 0);
                assert!(destination.port().unwrap() > 0);
                assert_eq!(source.address().is_none(), capture.version == "7.24.5");
                assert_eq!(destination.address(), Some("10.64.1.2".parse().unwrap()));
                assert!(row.rx.unwrap() > 0);
                assert!(row.tx.unwrap() > 0);
                socks += 1;
            }
        }
    }
    assert_eq!(proxy, 20);
    assert_eq!(socks, 12);
}

#[test]
fn captured_proxy_removal_preserves_the_independent_connection_pair() {
    let captures: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/chr-live-proxy-socks-connections.json")).unwrap();
    for version in ["7.24.5", "6.49.22"] {
        let calls: Vec<_> = captures
            .as_array()
            .unwrap()
            .iter()
            .filter(|call| call["version"] == version)
            .collect();
        let remove = calls
            .iter()
            .position(|call| call["command"] == "/ip/proxy/connections/remove")
            .unwrap();
        assert_eq!(calls[remove]["traps"], serde_json::json!([]));
        let before = calls[remove - 1]["rows"].as_array().unwrap();
        let after = calls[remove + 1]["rows"].as_array().unwrap();
        assert_eq!(before.len(), 4);
        assert_eq!(after.len(), 2);
        assert_eq!(after, &before[2..]);
    }
}
