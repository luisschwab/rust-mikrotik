// SPDX-License-Identifier: MIT OR Apache-2.0

//! Configured software routing rows observed on disposable CHR guests.

use core::time::Duration;

use mikrotik_types::api::routing::RoutingBfdConfiguration;
use mikrotik_types::api::routing::RoutingCommunityList;
use mikrotik_types::api::routing::RoutingExtendedCommunityList;
use mikrotik_types::api::routing::RoutingIgmpProxyInterface;
use mikrotik_types::api::routing::RoutingLargeCommunityList;
use mikrotik_types::api::routing::RoutingRipInstance;
use mikrotik_types::api::routing::RoutingRipInterfaceTemplate;
use serde_json::json;

/// Decode the row fields returned by the routing profile fixtures.
#[test]
fn configured_routing_software_profiles_decode_chr_rows() {
    let standard: RoutingCommunityList = serde_json::from_value(json!({
        ".id": "*1", "list": "audit-community", "communities": "64512:90", "disabled": "true",
        "comment": "audit-community"
    }))
    .unwrap();
    assert_eq!(standard.communities.as_deref(), Some("64512:90"));
    assert_eq!(standard.disabled, Some(true));

    let large: RoutingLargeCommunityList = serde_json::from_value(json!({
        ".id": "*2", "list": "audit-large", "communities": "64512:90:1", "disabled": "true",
        "comment": "audit-large"
    }))
    .unwrap();
    assert_eq!(large.communities.as_deref(), Some("64512:90:1"));

    let extended: RoutingExtendedCommunityList = serde_json::from_value(json!({
        ".id": "*6", "list": "audit-ext", "communities": "rt:64512:90", "disabled": "true",
        "comment": "audit-ext"
    }))
    .unwrap();
    assert_eq!(extended.communities.as_deref(), Some("rt:64512:90"));

    let bfd: RoutingBfdConfiguration = serde_json::from_value(json!({
        ".id": "*3", "interfaces": "all", "min-rx": "300ms", "min-tx": "300ms",
        "multiplier": "3", "disabled": "true", "inactive": "true", "comment": "audit-bfd"
    }))
    .unwrap();
    assert_eq!(bfd.min_rx.unwrap().as_duration(), Duration::from_millis(300));
    assert_eq!(bfd.min_tx.unwrap().as_duration(), Duration::from_millis(300));
    assert_eq!(bfd.multiplier, Some(3));

    let rip: RoutingRipInstance = serde_json::from_value(json!({
        ".id": "*4", "name": "audit-rip", "afi": "ip", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(rip.afi.as_deref(), Some("ip"));

    let template: RoutingRipInterfaceTemplate = serde_json::from_value(json!({
        ".id": "*5", ".nextid": "*6", "instance": "audit-rip", "interfaces": "all", "disabled": "true"
    }))
    .unwrap();
    assert_eq!(template.instance.as_deref(), Some("audit-rip"));
    assert!(template.next_id.is_some());

    let igmp: RoutingIgmpProxyInterface = serde_json::from_value(json!({
        ".id": "*7", "interface": "audit-loop", "upstream": "false", "threshold": "1",
        "disabled": "true", "inactive": "true", "comment": "audit-igmp"
    }))
    .unwrap();
    assert_eq!(igmp.upstream, Some(false));
    assert_eq!(igmp.threshold, Some(1));
}
