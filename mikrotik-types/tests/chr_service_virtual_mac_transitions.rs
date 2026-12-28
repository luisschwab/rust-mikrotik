// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured service state flags and virtual-driver MAC no-ops.

use std::collections::BTreeMap;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::ip::IpService;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    version: String,
    command: String,
    rows: Vec<Row>,
    completion: Row,
    traps: Vec<Row>,
}

#[test]
fn paused_service_flags_and_ignored_mac_requests_preserve_other_configuration() {
    let calls: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-service-virtual-mac-transitions.json")).unwrap();
    let mut services: BTreeMap<String, Vec<IpService>> = BTreeMap::new();
    let mut ethernet: BTreeMap<String, Vec<Vec<EthernetInterface>>> = BTreeMap::new();
    for call in calls {
        assert!(call.traps.is_empty());
        assert!(call.completion.is_empty());
        if call.command == "/ip/service/print" {
            for row in call.rows {
                let mut ignored = Vec::new();
                let typed: IpService = deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap();
                assert!(ignored.is_empty(), "{ignored:?}");
                if typed.name.as_deref() == Some("www") {
                    services.entry(call.version.clone()).or_default().push(typed);
                }
            }
        } else if call.command == "/interface/ethernet/print" {
            let mut typed_rows = Vec::new();
            for row in call.rows {
                let mut ignored = Vec::new();
                typed_rows.push(deserialize_with_ignored(&row, |field| ignored.push(field.to_owned())).unwrap());
                assert!(ignored.is_empty(), "{ignored:?}");
            }
            ethernet.entry(call.version).or_default().push(typed_rows);
        }
    }
    assert_eq!(services.len(), 2);
    assert_eq!(ethernet.len(), 2);
    for rows in services.values() {
        assert_eq!(rows.len(), 4);
        for (row, disabled) in rows.iter().zip([false, true, false, true]) {
            assert_eq!(row.disabled, Some(disabled));
            assert_eq!(row.invalid, Some(disabled));
            let mut expected = rows[0].clone();
            expected.disabled = Some(disabled);
            expected.invalid = Some(disabled);
            assert_eq!(*row, expected);
        }
    }
    for prints in ethernet.values() {
        assert_eq!(prints.len(), 5);
        assert_eq!(prints[0].len(), 2);
        assert!(prints[0].iter().all(|row| row.mac_address == row.orig_mac_address));
        assert!(prints.iter().all(|rows| *rows == prints[0]));
    }
}
