// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connected `PPPoE` replies captured from owned v6 and v7 virtual peers.

use std::collections::BTreeMap;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::PppIpServerInterface;
use mikrotik_types::api::interface::PppoeClientInterface;
use mikrotik_types::api::interface::PppoeClientMonitor;
use mikrotik_types::api::interface::PppoeConnectionStatus;
use mikrotik_types::api::interface::PppoeScanResult;
use mikrotik_types::api::interface::PppoeServerInterface;
use mikrotik_types::api::service::PppActive;
use mikrotik_types::api::service::PppCallerId;
use mikrotik_types::api::service::PppSecret;
use mikrotik_types::api::service::PppService;
use serde::de::DeserializeOwned;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let typed = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled PPPoE fields: {ignored:?}");
    typed
}

#[test]
fn connected_peers_keep_mac_and_ip_domains_distinct_on_both_heads() {
    let captures: BTreeMap<String, BTreeMap<String, Vec<Row>>> =
        serde_json::from_str(include_str!("fixtures/chr-pppoe-live.json")).unwrap();
    for (version, menus) in captures {
        let server: PppoeServerInterface = strict(&menus["/interface/pppoe-server/print"][0]);
        let active: PppActive = strict(&menus["/ppp/active/print"][0]);
        let client: PppoeClientInterface = strict(&menus["/interface/pppoe-client/print"][0]);
        let monitor: PppoeClientMonitor = strict(&menus["/interface/pppoe-client/monitor"][0]);
        assert_eq!(server.dynamic, Some(true));
        assert_eq!(server.running, Some(true));
        assert_eq!(client.running, Some(true));
        assert_eq!(active.service, Some(PppService::Pppoe));
        assert_eq!(active.caller_id, server.remote_address.map(PppCallerId::Mac));
        assert_eq!(active.address.unwrap().to_string(), "198.51.100.2");
        assert_eq!(monitor.local_address, active.address);
        assert_eq!(monitor.remote_address.unwrap().to_string(), "198.51.100.1");
        assert_eq!(monitor.status, Some(PppoeConnectionStatus::Connected));
        assert_eq!(monitor.active_links, Some(1));
        assert_eq!(monitor.mtu, server.mtu);
        assert_eq!(monitor.mru, server.mru);
        assert_eq!(server.mtu, Some(if version == "v6" { 1480 } else { 1492 }));
        assert_eq!(monitor.local_ipv6_address.is_some(), version == "v7");
        assert_eq!(monitor.remote_ipv6_address.is_some(), version == "v7");
        assert_eq!(active.session_id.as_ref().unwrap().as_str(), "0x81000000");
        assert_eq!(active.radius, Some(false));
        assert_eq!(
            serde_json::from_value::<PppActive>(serde_json::to_value(&active).unwrap()).unwrap(),
            active
        );
        assert_eq!(
            serde_json::from_value::<PppoeServerInterface>(serde_json::to_value(&server).unwrap()).unwrap(),
            server
        );
        assert_eq!(
            serde_json::from_value::<PppoeClientMonitor>(serde_json::to_value(&monitor).unwrap()).unwrap(),
            monitor
        );
    }
}

#[test]
fn invalid_domains_and_unknown_services_do_not_decode_as_connected_rows() {
    assert!(
        mikrotik_types::deserialize::<PppoeServerInterface>(&Row::from([(
            "remote-address".into(),
            "198.51.100.2".into()
        ),]))
        .is_err()
    );
    assert!(
        mikrotik_types::deserialize::<PppoeClientMonitor>(&Row::from([(
            "local-ipv6-address".into(),
            "198.51.100.2".into()
        ),]))
        .is_err()
    );
    for service in ["any", "async", "isdn", "l2tp", "ovpn", "pppoe", "pptp", "sstp"] {
        let secret: PppSecret = strict(&Row::from([("service".into(), service.into())]));
        assert!(secret.service.is_some());
    }
    assert!(mikrotik_types::deserialize::<PppSecret>(&Row::from([("service".into(), "invalid".into())])).is_err());
    for (value, expected) in [
        ("192.0.2.1", PppCallerId::Ip("192.0.2.1".parse().unwrap())),
        (
            "02:52:00:00:00:02",
            PppCallerId::Mac("02:52:00:00:00:02".parse().unwrap()),
        ),
        ("+15550100", PppCallerId::Other("+15550100".into())),
    ] {
        let actual: PppCallerId = serde_json::from_value(serde_json::json!(value)).unwrap();
        assert_eq!(actual, expected);
        let wire: String = serde_json::from_value(serde_json::to_value(actual).unwrap()).unwrap();
        assert_eq!(wire.to_lowercase(), value.to_lowercase());
    }
}

#[test]
fn ip_carried_ppp_servers_accept_ip_endpoints_and_reject_ethernet_peer_identities() {
    for address in ["192.0.2.2", "2001:db8::2"] {
        let row = Row::from([
            ("remote-address".into(), address.into()),
            ("dynamic".into(), "true".into()),
        ]);
        let typed: PppIpServerInterface = strict(&row);
        assert_eq!(typed.remote_address.unwrap().to_string(), address);
        assert_eq!(typed.dynamic, Some(true));
        assert_eq!(
            serde_json::from_value::<PppIpServerInterface>(serde_json::to_value(&typed).unwrap()).unwrap(),
            typed
        );
    }
    assert!(
        mikrotik_types::deserialize::<PppIpServerInterface>(&Row::from([(
            "remote-address".into(),
            "02:52:00:00:00:02".into()
        )]))
        .is_err()
    );
}

/// Actual v6 discovery frames expose a section marker absent from the prose command documentation.
#[test]
fn native_discovery_frames_decode_section_and_ethernet_identity_strictly() {
    let captures: Vec<serde_json::Value> = serde_json::from_str(include_str!("fixtures/chr-pppoe-scan.json")).unwrap();
    assert!(!captures.is_empty());
    for capture in captures {
        let row: Row = serde_json::from_value(capture["row"].clone()).unwrap();
        let typed: PppoeScanResult = strict(&row);
        assert!(typed.section.is_some());
        assert_eq!(typed.ac_name.as_deref(), Some("MikroTik"));
        assert_eq!(typed.service.as_deref(), Some("audit-pppoe"));
        assert_eq!(typed.mac_address, Some("02:52:00:01:00:02".parse().unwrap()));
        let mut invalid = row.clone();
        invalid.insert("mac-address".into(), "192.0.2.2".into());
        assert!(mikrotik_types::deserialize::<PppoeScanResult>(&invalid).is_err());
        invalid = row;
        invalid.insert(".section".into(), "-1".into());
        assert!(mikrotik_types::deserialize::<PppoeScanResult>(&invalid).is_err());
    }
}
