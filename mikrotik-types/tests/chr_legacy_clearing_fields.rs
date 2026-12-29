// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native disabled legacy clears and independent traffic-template associations.

use core::net::IpAddr;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::api::ip::UpnpInterface;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::RoutingFilterV6;
use mikrotik_types::api::routing::RoutingPrefixListV6;
use mikrotik_types::api::service::CapsManAccessList;
use mikrotik_types::api::tool::TrafficGeneratorStream;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;
use mikrotik_types::api::tool::TrafficTemplateData;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    synthetic_fields: Vec<String>,
    row: Row,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_string())).unwrap();
    assert!(ignored.is_empty(), "unconsumed native fields: {ignored:?}");
    typed
}

fn configured(capture: &Capture) -> bool {
    match capture.command.as_str() {
        "/caps-man/access-list/print" => {
            let row = strict::<CapsManAccessList>(&capture.row);
            assert_eq!(row.disabled, Some(true));
            assert_eq!(row.vlan_mode.as_deref(), Some("use-tag"));
            if let Some(vlan) = row.vlan_id {
                assert_eq!(vlan, 4091);
                true
            } else {
                false
            }
        }
        "/ip/upnp/interfaces/print" => {
            let row = strict::<UpnpInterface>(&capture.row);
            assert_eq!(row.disabled, Some(true));
            if let Some(address) = row.forced_ip {
                assert_eq!(address, "203.0.113.129".parse::<IpAddr>().unwrap());
                true
            } else {
                false
            }
        }
        "/routing/bgp/peer/print" => {
            let row = strict::<BgpPeer>(&capture.row);
            assert_eq!(row.disabled, Some(true));
            assert_eq!(row.remote_as, Some(64514));
            if let Some(limit) = row.max_prefix_limit {
                assert_eq!(limit, 4090);
                true
            } else {
                false
            }
        }
        "/routing/filter/print" => {
            let row = strict::<RoutingFilterV6>(&capture.row);
            assert_eq!(row.disabled, Some(true));
            row.prefix.is_some()
        }
        "/routing/prefix-lists/print" => {
            let row = strict::<RoutingPrefixListV6>(&capture.row);
            assert_eq!(row.disabled, Some(true));
            if let Some(length) = row.prefix_length {
                assert!(["0-32", "24-28"].contains(&length.as_str()));
                length == "24-28"
            } else {
                false
            }
        }
        "/tool/traffic-generator/raw-packet-template/print" => {
            let row = strict::<TrafficRawPacketTemplate>(&capture.row);
            assert_eq!(row.dynamic, Some(false));
            assert_eq!(row.data, Some(TrafficTemplateData::Incrementing));
            assert_eq!(row.header_length, Some(14));
            row.port.as_deref().is_some_and(|port| !port.is_empty())
        }
        "/tool/traffic-generator/stream/print" => {
            let row = strict::<TrafficGeneratorStream>(&capture.row);
            assert!(row.disabled.is_some());
            assert_eq!(row.pps, Some(1));
            assert!(
                row.tx_template
                    .as_deref()
                    .unwrap()
                    .starts_with("audit-batch-stream-template-parent-")
            );
            row.port.as_deref().is_some_and(|port| !port.is_empty())
        }
        other => panic!("unexpected native endpoint {other}"),
    }
}

#[test]
fn native_legacy_clears_preserve_configured_and_absent_values() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-legacy-clearing-fields.json")).unwrap();
    let mut witnessed = BTreeSet::new();
    for capture in &captures {
        assert!(capture.synthetic_fields.is_empty());
        witnessed.insert((
            capture.router_os_version.clone(),
            capture.command.clone(),
            configured(capture),
        ));
    }
    for command in [
        "/caps-man/access-list/print",
        "/ip/upnp/interfaces/print",
        "/routing/bgp/peer/print",
        "/routing/filter/print",
        "/routing/prefix-lists/print",
        "/tool/traffic-generator/raw-packet-template/print",
        "/tool/traffic-generator/stream/print",
    ] {
        for configured in [false, true] {
            assert!(witnessed.contains(&("6.49.20".into(), command.into(), configured)));
        }
    }
}

#[test]
fn legacy_vlan_fields_reject_noninteger_wire_values() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-legacy-clearing-fields.json")).unwrap();
    let mut row = captures
        .into_iter()
        .find(|capture| capture.command == "/caps-man/access-list/print" && capture.row.contains_key("vlan-id"))
        .unwrap()
        .row;
    row.insert("vlan-id".into(), "not-a-vlan".into());
    assert!(deserialize_with_ignored::<CapsManAccessList, _>(&row, |_| {}).is_err());
}
