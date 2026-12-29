// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured software constructors must decode every returned field and preserve presence flags.

use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::Address;
use mikrotik_types::api::ip::DhcpClientOption;
use mikrotik_types::api::ip::DhcpServerOption;
use mikrotik_types::api::ip::DhcpServerOptionSet;
use mikrotik_types::api::ip::Ipv6Address;
use mikrotik_types::api::routing::RoutingTable;
use mikrotik_types::api::system::LoggingAction;
use mikrotik_types::api::system::Script;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    version: String,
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
fn constructors_decode_all_fields_and_fib_presence_is_not_an_empty_boolean() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-eight-row-families.json")).unwrap();
    let mut main_tables = 0;
    let mut owned_tables = 0;
    let mut sources = 0;
    let mut models = BTreeSet::new();
    for capture in captures {
        if !capture.traps.is_empty() || !capture.command.ends_with("/print") {
            continue;
        }
        for row in capture.rows {
            models.insert(capture.command.clone());
            match capture.command.as_str() {
                "/ip/address/print" => {
                    let _: Address = strict(&row);
                }
                "/ipv6/address/print" => {
                    let _: Ipv6Address = strict(&row);
                }
                "/ip/dhcp-client/option/print" => {
                    let _: DhcpClientOption = strict(&row);
                }
                "/ip/dhcp-server/option/print" => {
                    let _: DhcpServerOption = strict(&row);
                }
                "/ip/dhcp-server/option/sets/print" => {
                    let _: DhcpServerOptionSet = strict(&row);
                }
                "/routing/table/print" => {
                    assert!(capture.version.starts_with("7."));
                    let table: RoutingTable = strict(&row);
                    if row["name"] == "main" {
                        assert_eq!(table.fib, Some(true));
                        assert_eq!(row["fib"], "");
                        main_tables += 1;
                    } else {
                        assert_eq!(table.fib, None);
                        owned_tables += 1;
                    }
                }
                "/system/script/print" => {
                    let script: Script = strict(&row);
                    assert_eq!(script.source.as_ref().unwrap().expose_secret(), b":local audit 1;");
                    assert!(!format!("{script:?}").contains(":local audit"));
                    assert!(serde_json::to_value(&script).unwrap().get("source").is_none());
                    sources += 1;
                }
                "/system/logging/action/print" => {
                    let _: LoggingAction = strict(&row);
                }
                _ => panic!("unexpected capture command"),
            }
        }
    }
    assert_eq!(models.len(), 8);
    assert_eq!((main_tables, owned_tables, sources), (2, 2, 4));
}
