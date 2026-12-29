// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native legacy routing rows retain authentication, intervals, flags, and secrets.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::routing::OspfVirtualLinkAuthentication;
use mikrotik_types::api::routing::RoutingBfdInterface;
use mikrotik_types::api::routing::RoutingOspfVirtualLinkV6;
use serde::de::DeserializeOwned;

#[path = "support/command_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
    value
}

#[test]
fn native_virtual_link_authentication_and_bfd_flags_decode_without_ignored_fields() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-legacy-bfd-virtual-links.json")).unwrap();
    let mut modes = BTreeSet::new();
    let mut enabled = false;
    let mut using_bfd = false;
    let mut builtin_bfd = false;
    for capture in captures {
        for row in capture.rows {
            match capture.command.as_str() {
                "/routing/bfd/interface/print" => {
                    let value = strict::<RoutingBfdInterface>(&row);
                    assert_eq!(value.interval.unwrap().as_duration(), Duration::from_millis(200));
                    assert_eq!(value.min_rx.unwrap().as_duration(), Duration::from_millis(200));
                    builtin_bfd |= value.default == Some(true);
                }
                "/routing/ospf/virtual-link/print" => {
                    let value = strict::<RoutingOspfVirtualLinkV6>(&row);
                    modes.insert(row["authentication"].clone());
                    assert!(value.neighbor_id.is_some());
                    assert!(value.transit_area.is_some());
                    assert_eq!(value.authentication_key_id, Some(1));
                    assert_eq!(value.instance_id, Some(0));
                    enabled |= value.disabled == Some(false);
                    using_bfd |= value.use_bfd == Some(true);
                    assert_eq!(value.invalid, Some(true));
                }
                _ => panic!("unexpected legacy routing endpoint"),
            }
        }
    }
    assert_eq!(modes, ["none", "simple", "md5"].into_iter().map(String::from).collect());
    assert!(enabled && using_bfd && builtin_bfd);
}

#[test]
fn virtual_link_secrets_remain_private_and_malformed_domains_are_rejected() {
    let row = Row::from([
        ("neighbor-id".into(), "192.0.2.20".into()),
        ("authentication".into(), "md5".into()),
        ("authentication-key".into(), "public-fixture-secret-marker".into()),
    ]);
    let value = strict::<RoutingOspfVirtualLinkV6>(&row);
    assert_eq!(value.authentication, Some(OspfVirtualLinkAuthentication::Md5));
    assert!(!format!("{value:?}").contains("public-fixture-secret-marker"));
    assert!(
        !serde_json::to_string(&value)
            .unwrap()
            .contains("public-fixture-secret-marker")
    );
    for (field, invalid) in [
        ("neighbor-id", "not-a-router-id"),
        ("authentication", "unknown-method"),
        ("authentication-key-id", "NaN"),
        ("instance-id", "-1"),
        ("use-bfd", "unknown"),
    ] {
        assert!(
            deserialize_with_ignored::<RoutingOspfVirtualLinkV6, _>(
                &Row::from([(field.into(), invalid.into())]),
                |_| {}
            )
            .is_err()
        );
    }
}
