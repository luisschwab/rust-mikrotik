// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native empty/programmed DHCP server rows preserve typed lists and private program text.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::DhcpServer;
use mikrotik_types::deserialize;

#[path = "support/router_os_row.rs"]
mod capture;
use capture::Capture;

#[test]
fn native_dhcp_server_programs_and_address_lists_decode_without_ignored_fields() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-dhcp-server-programs.json")).unwrap();
    assert_eq!(captures.len(), 4);
    for capture in captures {
        let mut ignored = Vec::new();
        let server: DhcpServer =
            deserialize_with_ignored(&capture.row, |field| ignored.push(field.to_owned())).unwrap();
        assert!(ignored.is_empty());
        assert_eq!(
            server.lease_script.as_ref().unwrap().expose_secret(),
            capture.row["lease-script"].as_bytes()
        );
        if capture.row.get("address-lists").is_some_and(|value| !value.is_empty()) {
            assert_eq!(capture.router_os_version, "7.24.5");
            assert_eq!(
                server.address_lists.iter().map(ToString::to_string).collect::<Vec<_>>(),
                ["auditCaptureBound", "auditCapturePeer"]
            );
        } else {
            assert!(server.address_lists.is_empty());
        }
        assert!(serde_json::to_value(&server).unwrap().get("lease-script").is_none());
        assert!(!format!("{server:?}").contains("owned-dhcp-lease-fixture"));
    }
}

#[test]
fn dhcp_programs_do_not_leak_embedded_credentials() {
    let server: DhcpServer = deserialize(&Row::from([(
        "lease-script".into(),
        r#":local password "private-dhcp-program-fixture""#.into(),
    )]))
    .unwrap();
    assert!(!format!("{server:?}").contains("private-dhcp-program-fixture"));
    assert!(serde_json::to_value(server).unwrap().get("lease-script").is_none());
}
