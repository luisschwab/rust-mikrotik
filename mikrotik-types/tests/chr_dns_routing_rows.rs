// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode configured DNS and routing rows observed on `RouterOS` v7 CHRs.

use mikrotik_types::Row;
use mikrotik_types::api::ip::DnsAdlist;
use mikrotik_types::api::routing::RoutingFilterRule;
use mikrotik_types::api::routing::RoutingOspfAreaRange;
use mikrotik_types::deserialize;
use mikrotik_types::primitives::IpPrefix;

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn configured_dns_adlist_and_routing_rule_values_decode() {
    let adlist = deserialize::<DnsAdlist>(&row(&[
        (".id", "*1"),
        ("url", "https://example.invalid/audit-adlist.txt"),
        ("name-count", "0"),
        ("match-count", "0"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(adlist.name_count, Some(0));
    assert_eq!(adlist.match_count, Some(0));
    assert_eq!(adlist.disabled, Some(true));
    assert!(deserialize::<DnsAdlist>(&row(&[("name-count", "many")])).is_err());

    let filter = deserialize::<RoutingFilterRule>(&row(&[
        (".id", "*2"),
        ("chain", "audit-filter"),
        ("rule", "accept"),
        ("disabled", "true"),
        ("inactive", "true"),
    ]))
    .unwrap();
    assert_eq!(filter.rule.as_deref(), Some("accept"));
    assert_eq!(filter.inactive, Some(true));
    assert!(deserialize::<RoutingFilterRule>(&row(&[("disabled", "unknown")])).is_err());
}

#[test]
fn ospf_area_range_prefix_decodes() {
    let range = deserialize::<RoutingOspfAreaRange>(&row(&[
        (".id", "*3"),
        ("area", "audit-ospf-area"),
        ("prefix", "198.19.0.0/24"),
        ("advertise", "true"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(range.prefix.as_ref().map(IpPrefix::as_str), Some("198.19.0.0/24"));
    assert_eq!(range.advertise, Some(true));
    assert!(deserialize::<RoutingOspfAreaRange>(&row(&[("prefix", "bad-prefix")])).is_err());
}
