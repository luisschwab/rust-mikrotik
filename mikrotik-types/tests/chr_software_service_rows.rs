// SPDX-License-Identifier: MIT OR Apache-2.0

//! Decode populated software service rows observed on v6 and v7 CHR.

use mikrotik_types::Row;
use mikrotik_types::api::ip::HotspotServer;
use mikrotik_types::api::ip::IpsecIdentity;
use mikrotik_types::api::ip::TftpRule;
use mikrotik_types::api::service::RadiusServer;
use mikrotik_types::api::tool::ToolGraphingInterface;
use mikrotik_types::api::tool::ToolGraphingQueue;
use mikrotik_types::api::tool::ToolGraphingResource;
use mikrotik_types::deserialize;
use serde::Deserialize;

#[derive(Deserialize)]
struct GraphingQueueCapture {
    router_os_version: String,
    row: Row,
}

#[test]
fn native_queue_graph_flags_are_boolean_domains() {
    let captures: Vec<GraphingQueueCapture> =
        serde_json::from_str(include_str!("fixtures/chr-graphing-queue-boolean-rows.json")).unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        let graph = deserialize::<ToolGraphingQueue>(&capture.row).unwrap();
        assert_eq!(graph.allow_target, Some(true));
        assert_eq!(graph.store_on_disk, Some(capture.router_os_version == "6.49.22"));
    }
    for field in ["allow-target", "store-on-disk"] {
        assert!(deserialize::<ToolGraphingQueue>(&row(&[(field, "perhaps")])).is_err());
    }
}

fn row(fields: &[(&str, &str)]) -> Row {
    fields
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn hotspot_tftp_and_resource_fields_decode() {
    let hotspot = deserialize::<HotspotServer>(&row(&[
        (".id", "*1"),
        ("name", "audit-hotspot-server"),
        ("interface", "audit-vlan"),
        ("addresses-per-mac", "2"),
        ("HTTPS", "false"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(hotspot.addresses_per_mac, Some(2));
    assert_eq!(hotspot.https, Some(false));
    assert!(deserialize::<HotspotServer>(&row(&[("HTTPS", "invalid")])).is_err());

    let tftp = deserialize::<TftpRule>(&row(&[
        (".id", "*2"),
        ("ip-addresses", "192.0.2.0/24"),
        ("reading-window-size", "1"),
        ("hits", "0"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(tftp.reading_window_size.as_deref(), Some("1"));
    assert_eq!(serde_json::to_value(&tftp).unwrap()["reading-window-size"], "1");
    let tftp_none = deserialize::<TftpRule>(&row(&[("reading-window-size", "none")])).unwrap();
    assert_eq!(tftp_none.reading_window_size.as_deref(), Some("none"));
    assert_eq!(serde_json::to_value(&tftp_none).unwrap()["reading-window-size"], "none");
    assert_eq!(tftp.hits, Some(0));
    assert!(deserialize::<TftpRule>(&row(&[("hits", "NaN")])).is_err());

    let resource = deserialize::<ToolGraphingResource>(&row(&[
        (".id", "*3"),
        ("allow-address", "192.0.2.0/24"),
        ("store-on-disk", "false"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(resource.store_on_disk, Some(false));

    let graphing_interface = deserialize::<ToolGraphingInterface>(&row(&[
        (".id", "*4"),
        ("interface", "audit-bridge"),
        ("store-on-disk", "false"),
    ]))
    .unwrap();
    assert_eq!(graphing_interface.store_on_disk, Some(false));
    assert!(deserialize::<ToolGraphingInterface>(&row(&[("store-on-disk", "invalid")])).is_err());
}

#[test]
fn service_secrets_remain_private_in_snapshots() {
    let identity = deserialize::<IpsecIdentity>(&row(&[
        ("peer", "audit-peer"),
        ("auth-method", "pre-shared-key"),
        ("secret", "private-ipsec-marker"),
        ("key", "private-key-marker"),
        ("remote-key", "private-remote-key-marker"),
        ("password", "private-password-marker"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(identity.disabled, Some(true));
    assert!(identity.secret.is_some());
    assert!(!format!("{identity:?}").contains("private-ipsec-marker"));
    assert!(
        !serde_json::to_string(&identity)
            .unwrap()
            .contains("private-ipsec-marker")
    );
    for marker in [
        "private-key-marker",
        "private-remote-key-marker",
        "private-password-marker",
    ] {
        assert!(!format!("{identity:?}").contains(marker));
        assert!(!serde_json::to_string(&identity).unwrap().contains(marker));
    }

    let radius = deserialize::<RadiusServer>(&row(&[
        ("address", "192.0.2.2"),
        ("authentication-port", "1812"),
        ("accounting-backup", "false"),
        ("secret", "private-radius-marker"),
        ("disabled", "true"),
    ]))
    .unwrap();
    assert_eq!(radius.authentication_port, Some(1812));
    assert!(radius.secret.is_some());
    assert!(!format!("{radius:?}").contains("private-radius-marker"));
    assert!(
        !serde_json::to_string(&radius)
            .unwrap()
            .contains("private-radius-marker")
    );
    assert!(deserialize::<RadiusServer>(&row(&[("authentication-port", "NaN")])).is_err());
}
