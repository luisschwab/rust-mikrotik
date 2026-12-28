// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static lease policy and generated queue captures from owned DHCP peers.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::FirewallAddressListEntry;
use mikrotik_types::api::queue::SimpleQueue;
use mikrotik_types::primitives::FirewallAddressListName;
use mikrotik_types::primitives::QueueTypeName;
use serde::de::DeserializeOwned;

#[path = "support/router_os_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled static DHCP fields: {ignored:?}");
    typed
}

#[test]
fn static_leases_decode_policy_and_dynamic_queue_fields_on_both_heads() {
    check_static_lease(include_str!("fixtures/chr-dhcp-static.json"), 56, 2);
}

#[test]
fn renewed_static_leases_preserve_policy_with_empty_v6_address_list() {
    check_static_lease(include_str!("fixtures/chr-dhcp-static-renew.json"), 0, 0);
}

fn check_static_lease(json: &str, v6_upload: u64, v6_address_count: usize) {
    let captures: Vec<Capture> = serde_json::from_str(json).unwrap();
    assert_eq!(captures.len(), 8);
    for capture in captures {
        match capture.command.as_str() {
            "/ip/dhcp-server/lease/print" => {
                let lease: DhcpLease = strict(&capture.rows[0]);
                assert_eq!(lease.dynamic, Some(false));
                assert_eq!(
                    lease.lease_time.as_ref().unwrap().as_duration(),
                    Duration::from_secs(180)
                );
                assert_eq!(lease.rate_limit.as_deref(), Some("1M/2M"));
                assert_eq!(
                    lease
                        .address_lists
                        .iter()
                        .map(FirewallAddressListName::as_str)
                        .collect::<Vec<_>>(),
                    ["audit-dhcp-one", "audit-dhcp-two"]
                );
                assert_eq!(lease.always_broadcast, Some(true));
                assert_eq!(lease.use_src_mac, Some(true));
                assert_eq!(lease.allow_dual_stack_queue, Some(false));
                if capture.router_os_version == "6.49.22" {
                    assert_eq!(lease.insert_queue_before.as_deref(), Some("first"));
                    assert!(lease.queue_type.is_none());
                } else {
                    assert_eq!(capture.router_os_version, "7.24.5");
                    assert_eq!(
                        lease.queue_type.as_ref().map(QueueTypeName::as_str),
                        Some("default-small")
                    );
                }
                assert_eq!(
                    serde_json::from_value::<DhcpLease>(serde_json::to_value(&lease).unwrap()).unwrap(),
                    lease
                );
                let mut bad = capture.rows[0].clone();
                bad.insert("lease-time".to_owned(), "bad-lifetime".to_owned());
                assert!(mikrotik_types::deserialize::<DhcpLease>(&bad).is_err());
            }
            "/queue/simple/print" => {
                let queue: SimpleQueue = strict(&capture.rows[0]);
                assert_eq!(queue.dynamic, Some(true));
                assert_eq!(queue.invalid, Some(false));
                assert_eq!(queue.target.as_deref(), Some("198.51.100.20/32"));
                assert_eq!(queue.max_limit.as_deref(), Some("1000000/2000000"));
                assert_eq!(queue.queue.as_deref(), Some("default-small/default-small"));
                assert_eq!(
                    queue.bytes.unwrap().upload,
                    if capture.router_os_version == "6.49.22" {
                        v6_upload
                    } else {
                        0
                    }
                );
            }
            "/ip/firewall/address-list/print" => {
                let count = if capture.router_os_version == "6.49.22" {
                    v6_address_count
                } else {
                    2
                };
                assert_eq!(capture.rows.len(), count);
                for raw in capture.rows {
                    let list: FirewallAddressListEntry = strict(&raw);
                    assert_eq!(list.dynamic, Some(true));
                    assert_eq!(list.address.as_deref(), Some("198.51.100.20"));
                }
            }
            "/ip/dhcp-client/print" => {
                for raw in capture.rows {
                    let _: DhcpClient = strict(&raw);
                }
            }
            other => panic!("unexpected static DHCP capture: {other}"),
        }
    }
}

#[test]
fn queue_type_names_preserve_custom_spelling_and_reject_empty_names() {
    for wire in ["default-small", "Custom Queue Type"] {
        let name: QueueTypeName = wire.parse().unwrap();
        assert_eq!(name.as_str(), wire);
        assert_eq!(
            serde_json::from_str::<QueueTypeName>(&serde_json::to_string(&name).unwrap()).unwrap(),
            name
        );
    }
    assert!("".parse::<QueueTypeName>().is_err());
}
