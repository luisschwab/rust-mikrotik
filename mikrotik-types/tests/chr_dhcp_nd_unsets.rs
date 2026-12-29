// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native optional properties used by release-specific unset regressions.

use core::net::Ipv6Addr;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpRelay;
use mikrotik_types::api::ip::Ipv6NeighborDiscovery;
use mikrotik_types::primitives::InterfaceName;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    row: Row,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_string())).unwrap();
    assert!(ignored.is_empty(), "unconsumed fields: {ignored:?}");
    value
}

#[test]
fn native_nd_dns_and_lease_queue_flag_decode_without_ignored_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-dhcp-nd-unsets.json")).unwrap();
    for capture in captures {
        match capture.command.as_str() {
            "/ipv6/nd/print" => {
                let row: Ipv6NeighborDiscovery = strict(&capture.row);
                if capture.row.contains_key("dns") {
                    assert_eq!(row.dns, vec!["2001:db8::53".parse::<Ipv6Addr>().unwrap()]);
                } else {
                    assert_eq!(row.pref64.len(), 1);
                    assert_eq!(row.pref64[0].to_string(), "64:ff9b::/96");
                }
            }
            "/ip/dhcp-server/lease/print" => {
                let row: DhcpLease = strict(&capture.row);
                if capture.router_os_version.starts_with("6.") {
                    assert_eq!(row.insert_queue_before.as_deref(), Some("audit-batch-dhcp-lease-queue"));
                    assert_eq!(row.rate_limit.as_deref(), Some("64000/64000"));
                } else {
                    assert_eq!(row.allow_dual_stack_queue, Some(false));
                }
            }
            "/ip/dhcp-relay/print" => {
                let row: DhcpRelay = strict(&capture.row);
                assert_eq!(row.relay_info_remote_id.as_deref(), Some("audit-batch-relay-remote-id"));
            }
            command => panic!("unexpected native fixture command {command}"),
        }
    }
}

#[test]
fn native_disabled_clients_preserve_empty_and_named_option_lists() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-dhcp-client-options.json")).unwrap();
    let mut configured = 0;
    for capture in captures {
        assert_eq!(capture.command, "/ip/dhcp-client/print");
        let row: DhcpClient = strict(&capture.row);
        assert_eq!(row.disabled, Some(true));
        assert_eq!(row.interface.as_ref().map(InterfaceName::as_str), Some("ether2"));
        assert_eq!(row.add_default_route, Some(false));
        assert_eq!(row.use_peer_dns, Some(false));
        assert_eq!(row.use_peer_ntp, Some(false));
        if capture.row.contains_key("dhcp-options") {
            configured += 1;
            assert_eq!(row.dhcp_options.as_deref(), Some("hostname"));
        } else {
            assert!(row.dhcp_options.is_none());
        }
    }
    assert_eq!(configured, 1);
}
