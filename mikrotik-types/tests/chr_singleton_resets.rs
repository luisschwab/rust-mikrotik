// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured singleton settings before and after owned CHR reset operations.

use core::time::Duration;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::Dns;
use mikrotik_types::api::ip::IpProxy;
use mikrotik_types::api::system::Identity;
use mikrotik_types::api::system::Note;
use serde::Deserialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    case: String,
    rows: Vec<Row>,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let decoded = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled reset-state fields: {ignored:?}");
    decoded
}

#[test]
fn configured_and_default_rows_consume_every_captured_field() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-singleton-resets.json")).unwrap();
    assert_eq!(captures.len(), 9);
    for capture in captures {
        assert!(matches!(capture.router_os_version.as_str(), "6.49.22" | "7.24.5"));
        assert_eq!(capture.rows.len(), 1);
        let row = &capture.rows[0];
        let configured = capture.case == "configured";
        match capture.command.as_str() {
            "/system/identity/print" => {
                let typed: Identity = strict(row);
                assert_eq!(
                    typed.name.as_deref(),
                    Some(if configured { "audit-reset-identity" } else { "CHR" })
                );
            }
            "/system/note/print" => {
                let typed: Note = strict(row);
                assert_eq!(typed.note.as_deref(), configured.then_some("audit-reset-note"));
                assert_eq!(typed.show_at_login, Some(true));
                assert_eq!(
                    typed.show_at_cli_login,
                    capture.router_os_version.starts_with("7.").then_some(false)
                );
            }
            "/ip/dns/print" => {
                let typed: Dns = strict(row);
                assert_eq!(typed.max_concurrent_queries, Some(if configured { 123 } else { 100 }));
                assert_eq!(typed.allow_remote_requests, Some(false));
                assert_eq!(
                    typed.cache_max_ttl.unwrap().as_duration(),
                    Duration::from_secs(7 * 86_400)
                );
            }
            "/ip/proxy/print" => {
                let typed: IpProxy = strict(row);
                assert_eq!(typed.max_client_connections, Some(if configured { 17 } else { 600 }));
                assert_eq!(typed.cache_administrator.as_deref(), Some("webmaster"));
                assert_eq!(typed.enabled, Some(false));
            }
            command => panic!("unexpected captured command: {command}"),
        }
    }
}
