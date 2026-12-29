// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public constructor captures retain every modeled field without publishing trigger code.

use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpRelay;
use mikrotik_types::api::ip::IpsecProfile;
use mikrotik_types::api::ip::Ipv6NeighborDiscovery;
use mikrotik_types::api::ip::Ipv6Pool;
use mikrotik_types::api::ip::KidControl;
use mikrotik_types::api::ip::Vrf;
use mikrotik_types::api::tool::TrafficMonitor;
use mikrotik_types::primitives::DhcpLeaseStatus;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    command: String,
    rows: Vec<Row>,
    traps: Vec<Row>,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
    value
}

#[test]
fn captured_control_rows_are_strictly_typed_and_trigger_sources_remain_private() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-control-row-families.json")).unwrap();
    let mut models = BTreeSet::new();
    let mut triggers = 0;
    let mut leases = 0;
    for capture in captures {
        if !capture.traps.is_empty() || !capture.command.ends_with("/print") {
            continue;
        }
        for row in capture.rows {
            models.insert(capture.command.clone());
            match capture.command.as_str() {
                "/ip/dhcp-relay/print" => {
                    let _: DhcpRelay = strict(&row);
                }
                "/ipv6/pool/print" => {
                    let _: Ipv6Pool = strict(&row);
                }
                "/ip/ipsec/profile/print" => {
                    let _: IpsecProfile = strict(&row);
                }
                "/ip/kid-control/print" => {
                    let _: KidControl = strict(&row);
                }
                "/ip/vrf/print" => {
                    let _: Vrf = strict(&row);
                }
                "/ipv6/nd/print" => {
                    let _: Ipv6NeighborDiscovery = strict(&row);
                }
                "/tool/traffic-monitor/print" => {
                    let monitor: TrafficMonitor = strict(&row);
                    assert_eq!(monitor.on_event.as_ref().unwrap().expose_secret(), ":local audit 1;");
                    assert!(!format!("{monitor:?}").contains(":local audit"));
                    assert!(serde_json::to_value(&monitor).unwrap().get("on-event").is_none());
                    triggers += 1;
                }
                "/ip/dhcp-server/lease/print" => {
                    let lease: DhcpLease = strict(&row);
                    assert_eq!(lease.status, Some(DhcpLeaseStatus::Waiting));
                    assert_eq!(lease.disabled, Some(true));
                    leases += 1;
                }
                _ => panic!("unexpected capture command"),
            }
        }
    }
    assert_eq!(models.len(), 8);
    assert_eq!((triggers, leases), (4, 4));
}
