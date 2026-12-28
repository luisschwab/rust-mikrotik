// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode `RouterOS` 6 policy-routing and filter rows captured from CHR.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_types::Row;
use mikrotik_types::api::ip::IpRouteRuleV6;
use mikrotik_types::api::ip::IpRouteVrfV6;
use mikrotik_types::api::routing::RoutingFilterV6;
use mikrotik_types::api::routing::RoutingPrefixListV6;
use mikrotik_types::deserialize;

#[test]
fn configured_v6_routing_rows_decode_on_chr() {
    let fixtures =
        serde_json::from_str::<BTreeMap<String, Vec<Row>>>(include_str!("fixtures/chr_v6_routing_rows.json")).unwrap();
    let mut covered = BTreeSet::new();
    macro_rules! check {
        ($path:literal, $model:ty) => {{
            let rows = &fixtures[$path];
            assert!(!rows.is_empty(), "{} has no fixture rows", $path);
            for row in rows {
                deserialize::<$model>(row).unwrap();
            }
            covered.insert($path);
        }};
    }
    check!("/ip/route/rule/print", IpRouteRuleV6);
    check!("/ip/route/vrf/print", IpRouteVrfV6);
    check!("/routing/filter/print", RoutingFilterV6);
    check!("/routing/prefix-lists/print", RoutingPrefixListV6);
    assert_eq!(covered.len(), fixtures.len());

    let rule = deserialize::<IpRouteRuleV6>(&fixtures["/ip/route/rule/print"][0]).unwrap();
    assert_eq!(rule.disabled, Some(true));
    assert_eq!(rule.inactive, Some(false));
    let prefix = deserialize::<RoutingPrefixListV6>(&fixtures["/routing/prefix-lists/print"][0]).unwrap();
    assert_eq!(prefix.prefix_length.as_deref(), Some("0-32"));
}

#[test]
fn v6_routing_rows_reject_invalid_ip_prefix() {
    let invalid = Row::from([("prefix".to_owned(), "invalid-prefix".to_owned())]);
    assert!(deserialize::<RoutingFilterV6>(&invalid).is_err());
}
