// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native NAT64 advertisement prefixes across representative `RouterOS` releases.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::ip::Ipv6NeighborDiscovery;
use mikrotik_types::primitives::IpPrefix;

#[path = "support/router_os_row.rs"]
mod capture;
use capture::Capture;

#[test]
fn native_pref64_covers_all_prefix_sizes_and_keeps_list_order() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-nd-pref64.json")).unwrap();
    let mut lengths = BTreeMap::<String, BTreeSet<u8>>::new();
    let mut lists = BTreeSet::new();
    for capture in captures {
        let mut ignored = Vec::new();
        let row = deserialize_with_ignored::<Ipv6NeighborDiscovery, _>(&capture.row, |field| {
            ignored.push(field.to_string());
        })
        .unwrap();
        assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
        assert_eq!(row.disabled, Some(true));
        assert!(row.pref64.iter().all(|prefix| prefix.address().is_ipv6()));
        let printed = &capture.row["pref64"];
        assert_eq!(
            row.pref64.iter().map(ToString::to_string).collect::<Vec<_>>().join(","),
            *printed
        );
        if row.pref64.len() == 2 {
            assert_eq!(row.pref64[0].to_string(), "64:ff9b::/96");
            assert_eq!(row.pref64[1].to_string(), "2001:db8:100:200::/64");
            lists.insert(capture.router_os_version.clone());
        }
        lengths
            .entry(capture.router_os_version)
            .or_default()
            .extend(row.pref64.iter().map(IpPrefix::prefix_length));
    }
    assert_eq!(lengths.len(), 3);
    assert_eq!(lists.len(), 3);
    for sizes in lengths.values() {
        assert_eq!(*sizes, BTreeSet::from([32, 40, 48, 56, 64, 96]));
    }
}
