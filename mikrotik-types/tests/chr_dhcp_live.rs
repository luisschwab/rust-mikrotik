// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bound DHCP clients and leases captured from owned virtual peers.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpServer;
use mikrotik_types::api::ip::DhcpServerNetwork;
use mikrotik_types::primitives::DhcpClientStatus;
use mikrotik_types::primitives::DhcpLeaseStatus;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    side: String,
    command: String,
    rows: Vec<Row>,
}
fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled DHCP fields: {ignored:?}");
    typed
}

#[test]
fn captured_dhcp_peers_decode_active_bindings_and_received_server_options() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-dhcp-live.json")).unwrap();
    assert_eq!(captures.len(), 8);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        match capture.command.as_str() {
            "/ip/dhcp-client/print" => {
                assert_eq!(capture.side, "client");
                let clients: Vec<DhcpClient> = capture.rows.iter().map(strict).collect();
                let client = clients
                    .iter()
                    .find(|row| row.interface.as_ref().unwrap().as_str() == "ether2")
                    .unwrap();
                assert_eq!(client.status, Some(DhcpClientStatus::Bound));
                assert_eq!(client.address.as_ref().unwrap().to_string(), "198.51.100.20/24");
                assert_eq!(client.primary_ntp.unwrap().to_string(), "198.51.100.1");
                assert_eq!(client.secondary_ntp.unwrap().to_string(), "198.51.100.2");
                assert_eq!(client.secondary_dns.unwrap().to_string(), "198.51.100.2");
                assert_eq!(client.use_peer_dns, Some(false));
                assert_eq!(client.use_peer_ntp, Some(false));
                assert_eq!(
                    serde_json::from_value::<DhcpClient>(serde_json::to_value(client).unwrap()).unwrap(),
                    *client
                );
            }
            "/ip/dhcp-server/lease/print" => {
                assert_eq!(capture.side, "server");
                let lease: DhcpLease = strict(&capture.rows[0]);
                assert_eq!(lease.status, Some(DhcpLeaseStatus::Bound));
                assert_eq!(lease.dynamic, Some(true));
                assert_eq!(lease.active_address, lease.address);
                assert_eq!(lease.active_mac_address, lease.mac_address);
                assert_eq!(lease.active_server.as_deref(), Some("audit-live-dhcp"));
                assert_eq!(lease.host_name.as_deref(), Some("audit-dhcp-client"));
                assert!(lease.expires_after.is_some());
            }
            "/ip/dhcp-server/print" => {
                let server: DhcpServer = strict(&capture.rows[0]);
                assert_eq!(server.disabled, Some(false));
                assert_eq!(server.invalid, Some(false));
            }
            "/ip/dhcp-server/network/print" => {
                let network: DhcpServerNetwork = strict(&capture.rows[0]);
                assert_eq!(network.ntp_server.len(), 2);
                assert_eq!(network.wins_server[0].to_string(), "198.51.100.3");
                let mut invalid = capture.rows[0].clone();
                invalid.insert("wins-server".to_owned(), "bad-address".to_owned());
                assert!(mikrotik_types::deserialize::<DhcpServerNetwork>(&invalid).is_err());
            }
            other => panic!("unexpected DHCP capture: {other}"),
        }
    }
}

#[test]
fn client_states_normalize_progress_markers_and_preserve_future_labels() {
    for (wire, expected) in [
        ("bound", DhcpClientStatus::Bound),
        ("searching...", DhcpClientStatus::Searching),
        ("requesting...", DhcpClientStatus::Requesting),
        ("rebinding...", DhcpClientStatus::Rebinding),
        ("renewing", DhcpClientStatus::Renewing),
        ("stopped", DhcpClientStatus::Stopped),
        ("stopping", DhcpClientStatus::Stopping),
        ("error", DhcpClientStatus::Error),
        ("future", DhcpClientStatus::Unknown("future".to_owned())),
    ] {
        assert_eq!(wire.parse::<DhcpClientStatus>().unwrap(), expected);
        assert_eq!(
            serde_json::from_str::<DhcpClientStatus>(&format!("\"{wire}\"")).unwrap(),
            expected
        );
    }
}
