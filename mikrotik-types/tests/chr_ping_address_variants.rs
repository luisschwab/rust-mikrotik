// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned loopback, isolated IPv6, and MAC timeout ping response shapes.

use core::net::IpAddr;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::primitives::PingHost;
use serde::Deserialize;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    command: String,
    case: String,
    rows: Vec<Row>,
}

#[test]
fn ipv6_and_mac_diagnostics_consume_every_field_including_error_rows() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-ping-address-variants.json")).unwrap();
    assert_eq!(captures.len(), 10);
    for capture in captures {
        assert_eq!(capture.command, "/ping");
        assert_eq!(capture.rows.len(), 2);
        for raw in &capture.rows {
            let mut ignored = Vec::new();
            let row: PingResult = deserialize_with_ignored(raw, |field| ignored.push(field.to_owned())).unwrap();
            assert!(ignored.is_empty(), "unmodeled ping fields: {ignored:?}");
            if capture.case.starts_with("mac-") {
                assert!(row.host.is_none());
                assert!(row.time.is_none());
                assert_eq!(row.status.as_deref(), Some("timeout"));
            } else if capture.router_os_version.starts_with("6.") {
                // The stock v6 CHR IPv6 package is disabled: retain its error
                // response as evidence, without claiming successful IPv6 use.
                assert!(row.host.is_none());
                assert_eq!(row.status.as_deref(), Some("could not make socket"));
            } else if row.received.is_some_and(|received| received > 0) {
                assert!(matches!(row.host, Some(PingHost::Ip(IpAddr::V6(_)))));
                assert!(row.time.is_some());
                assert_eq!(row.status.as_deref(), Some("echo reply"));
            } else {
                assert!(row.time.is_none());
                assert!(row.ttl.is_none());
                assert_eq!(row.received, Some(0));
                assert_eq!(row.packet_loss.unwrap().as_percent(), 100.0);
                assert!(row.status.is_some());
            }
        }
    }
}
