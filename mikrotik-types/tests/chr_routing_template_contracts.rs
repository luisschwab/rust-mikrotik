// SPDX-License-Identifier: MIT OR Apache-2.0

//! Conditional routing fields captured from an owned CHR with disabled parents.

use core::net::IpAddr;
use std::collections::BTreeSet;

use mikrotik_types::Row;
use mikrotik_types::api::routing::PimsmInstance;
use mikrotik_types::api::routing::PimsmInterfaceTemplate;
use mikrotik_types::api::routing::RipDefaultOrigination;
use mikrotik_types::api::routing::RoutingPimsmStaticRp;
use mikrotik_types::api::routing::RoutingRipInstance;
use mikrotik_types::api::routing::RoutingRipInterfaceTemplate;
use mikrotik_types::api::routing::RoutingRpki;
use mikrotik_types::deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[path = "support/versioned_rows.rs"]
mod capture;
use capture::Capture;

fn retained<T: DeserializeOwned + Serialize>(row: &Row) -> T {
    let value = deserialize::<T>(row).unwrap();
    let serialized = serde_json::to_value(&value).unwrap();
    for field in row.keys() {
        assert!(serialized.get(field).is_some(), "unmodeled captured field {field}");
    }
    value
}

fn rip_instance(row: &Row) {
    let value = retained::<RoutingRipInstance>(row);
    assert_eq!(value.name.as_deref(), Some("audit-next-rip"));
    if row.contains_key("route-timeout") {
        assert_eq!(value.route_timeout.unwrap().as_duration().as_secs(), 120);
        assert_eq!(value.route_gc_timeout.unwrap().as_duration().as_secs(), 180);
        assert_eq!(value.update_interval.unwrap().as_duration().as_secs(), 45);
    }
    if let Some(policy) = row.get("originate-default") {
        let expected = match policy.as_str() {
            "never" => RipDefaultOrigination::Never,
            "always" => RipDefaultOrigination::Always,
            "if-installed" => RipDefaultOrigination::IfInstalled,
            policy => panic!("unexpected captured origination policy {policy}"),
        };
        assert_eq!(value.originate_default, Some(expected));
    }
}

fn rip_template(row: &Row) {
    let value = retained::<RoutingRipInterfaceTemplate>(row);
    if row.contains_key("cost") {
        assert_eq!(value.cost, Some(3));
        assert_eq!(value.split_horizon, Some(true));
        assert_eq!(value.poison_reverse, Some(true));
        assert_eq!(value.use_bfd, row.contains_key("use-bfd").then_some(false));
    }
    if row.contains_key("source-addresses") {
        assert_eq!(value.source_addresses, ["192.0.2.200".parse::<IpAddr>().unwrap()]);
    }
}

fn pim_template(row: &Row) {
    let value = retained::<PimsmInterfaceTemplate>(row);
    if row.contains_key("hello-period") {
        assert_eq!(value.hello_period.unwrap().as_duration().as_secs(), 40);
        assert_eq!(value.priority, Some(3));
    }
    if row.contains_key(".nextid") {
        assert_eq!(value.next_id.unwrap().to_string(), "*2");
    }
    if row.contains_key("source-addresses") {
        assert_eq!(value.source_addresses, ["192.0.2.200".parse::<IpAddr>().unwrap()]);
    }
}

fn cache(row: &Row) {
    let value = retained::<RoutingRpki>(row);
    assert_eq!(value.address.as_deref(), Some("127.0.0.1"));
    assert_eq!(value.port, Some(3323));
    if row.contains_key("refresh-interval") {
        let expected = match row.get("refresh-interval").map(String::as_str) {
            Some("3600") => (3600, 600, 7200),
            Some("120") => {
                assert_eq!(value.preference, Some(3));
                (120, 180, 900)
            }
            interval => panic!("unexpected captured refresh interval {interval:?}"),
        };
        assert_eq!(value.refresh_interval.unwrap().as_duration().as_secs(), expected.0);
        assert_eq!(value.retry_interval.unwrap().as_duration().as_secs(), expected.1);
        assert_eq!(value.expire_interval.unwrap().as_duration().as_secs(), expected.2);
    }
    if row.get("disabled").map(String::as_str) == Some("false") {
        assert_eq!(value.vrf.as_deref(), Some("main"));
    }
}

#[test]
fn captures_keep_disabled_parents_and_enabled_child_diagnostics() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-routing-template-contracts.json")).unwrap();
    let mut inactive_children = BTreeSet::new();
    let mut cache_defaults = false;
    let mut configured_cache = false;
    let mut origination_modes = BTreeSet::new();
    for capture in captures {
        assert_eq!(capture.version, "7.24.5");
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/rip/instance/print" => {
                    rip_instance(&row);
                    if let Some(policy) = row.get("originate-default") {
                        origination_modes.insert(policy.clone());
                    }
                }
                "/routing/pimsm/instance/print" => {
                    let value = retained::<PimsmInstance>(&row);
                    assert_eq!(value.inactive, value.disabled);
                    if row.contains_key("rp-hash-mask-length") {
                        assert_eq!(value.rp_hash_mask_length, Some(28));
                    }
                }
                "/routing/rip/interface-template/print" => rip_template(&row),
                "/routing/pimsm/interface-template/print" => pim_template(&row),
                "/routing/pimsm/static-rp/print" => {
                    let value = retained::<RoutingPimsmStaticRp>(&row);
                    assert_eq!(value.address.unwrap().to_string(), "192.0.2.200");
                    assert_eq!(value.inactive, Some(true));
                }
                "/routing/rpki/print" => {
                    cache(&row);
                    cache_defaults |= row.get("refresh-interval").map(String::as_str) == Some("3600");
                    configured_cache |= row.get("refresh-interval").map(String::as_str) == Some("120");
                }
                path => panic!("unexpected captured endpoint {path}"),
            }
            if let Some(about) = row.get(".about") {
                assert_eq!(about, "instance is not active");
                assert_eq!(row.get("disabled").map(String::as_str), Some("false"));
                inactive_children.insert(capture.command.clone());
            }
        }
    }
    assert_eq!(inactive_children.len(), 3);
    assert!(cache_defaults && configured_cache);
    assert_eq!(
        origination_modes,
        BTreeSet::from(["always".into(), "if-installed".into(), "never".into()])
    );
}
