// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native policy rules retain address notation, actions, selectors, and thresholds.

use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::routing::RoutingRule;
use mikrotik_types::api::routing::RoutingRuleAction;
use mikrotik_types::primitives::ip::IpHostOrPrefix;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    rows: Vec<Row>,
}

#[test]
fn native_routing_rules_decode_all_captured_fields_and_address_forms() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-routing-rule-fields.json")).unwrap();
    let mut actions = BTreeSet::new();
    let mut host = false;
    let mut prefix = false;
    let mut interface = false;
    let mut threshold = false;
    let mut mark = false;
    for capture in captures {
        for raw in capture.rows {
            let mut ignored = Vec::new();
            let row: RoutingRule = deserialize_with_ignored(&raw, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "{ignored:?}");
            actions.insert(raw["action"].clone());
            host |= matches!(row.dst_address, Some(IpHostOrPrefix::Host(_)));
            prefix |= matches!(row.dst_address, Some(IpHostOrPrefix::Prefix(_)));
            interface |= row.interface.as_ref().is_some_and(|value| value.as_str() == "ether2");
            threshold |= row.min_prefix == Some(8);
            mark |= row.routing_mark.as_ref().is_some_and(|value| value.as_str() == "main");
            assert!(matches!(
                row.action,
                Some(
                    RoutingRuleAction::Lookup
                        | RoutingRuleAction::LookupOnlyInTable
                        | RoutingRuleAction::Drop
                        | RoutingRuleAction::Unreachable
                )
            ));
        }
    }
    assert!(host && prefix && interface && threshold && mark);
    assert_eq!(
        actions,
        BTreeSet::from(["lookup", "lookup-only-in-table", "drop", "unreachable"].map(str::to_owned))
    );
}

#[test]
fn malformed_policy_prefixes_and_unknown_actions_are_rejected() {
    for (field, value) in [
        ("src-address", "invalid"),
        ("dst-address", "192.0.2.0/33"),
        ("action", "invalid"),
        ("min-prefix", "4294967296"),
    ] {
        let row = Row::from([(field.into(), value.into())]);
        assert!(deserialize_with_ignored::<RoutingRule, _>(&row, |_| {}).is_err());
    }
    let row = Row::from([("min-prefix".into(), "4294967295".into())]);
    let rule = deserialize_with_ignored::<RoutingRule, _>(&row, |_| {}).unwrap();
    assert_eq!(rule.min_prefix, Some(u32::MAX));
}
