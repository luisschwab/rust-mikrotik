// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native catalog refresh rows retain every observed field, including empty lists.

use core::fmt::Debug;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgePortController;
use mikrotik_types::api::interface::BridgePortExtender;
use mikrotik_types::api::interface::WirelessCap;
use mikrotik_types::api::interface::WirelessSecurityProfile;
use mikrotik_types::api::interface::WirelessSniffer;
use mikrotik_types::api::ip::DhcpServerAlert;
use mikrotik_types::api::ip::HotspotProfile;
use mikrotik_types::api::ip::IpIpsecKeyQkd;
use mikrotik_types::api::ip::IpRouteNexthop;
use mikrotik_types::api::routing::BgpInstance;
use mikrotik_types::api::routing::RoutingBgpAggregateV6;
use mikrotik_types::api::routing::RoutingFilterV6;
use mikrotik_types::api::service::CapsManManager;
use mikrotik_types::api::system::SystemKeymatProvider;
use mikrotik_types::api::system::UpgradeMirror;
use mikrotik_types::primitives::InterfaceName;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[derive(Deserialize)]
struct Capture {
    router_os_version: String,
    model: String,
    row: Row,
    expected_fields: Vec<String>,
}

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let parsed = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled fields: {ignored:?}");
    parsed
}

#[test]
fn catalog_refresh_rows_consume_every_native_field() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-refresh-field-rows.json")).unwrap();
    assert_eq!(captures.len(), 12);
    for capture in captures {
        assert!(capture.router_os_version.starts_with("6.49.") || capture.router_os_version.starts_with("7."));
        let row = &capture.row;
        assert!(!capture.expected_fields.is_empty());
        assert!(capture.expected_fields.iter().all(|field| row.contains_key(field)));
        match capture.model.rsplit("::").next().unwrap() {
            "CapsManManager" => {
                strict::<CapsManManager>(row);
            }
            "BridgePortController" => {
                strict::<BridgePortController>(row);
            }
            "BridgePortExtender" => {
                strict::<BridgePortExtender>(row);
            }
            "WirelessCap" => {
                strict::<WirelessCap>(row);
            }
            "WirelessSniffer" => {
                strict::<WirelessSniffer>(row);
            }
            "DhcpServerAlert" => {
                strict::<DhcpServerAlert>(row);
            }
            "HotspotProfile" => {
                strict::<HotspotProfile>(row);
            }
            "IpIpsecKeyQkd" => {
                strict::<IpIpsecKeyQkd>(row);
            }
            "IpRouteNexthop" => {
                strict::<IpRouteNexthop>(row);
            }
            "RoutingBgpAggregateV6" => {
                strict::<RoutingBgpAggregateV6>(row);
            }
            "BgpInstance" => {
                strict::<BgpInstance>(row);
            }
            "RoutingFilterV6" => {
                strict::<RoutingFilterV6>(row);
            }
            model => panic!("unexpected model {model}"),
        }
    }
}

fn private_fields<T: DeserializeOwned + Serialize + Debug>(fields: &[&str]) {
    let row: Row = fields
        .iter()
        .map(|field| ((*field).to_owned(), "fixture-private-token".to_owned()))
        .collect();
    let parsed: T = strict(&row);
    assert!(!format!("{parsed:?}").contains("fixture-private-token"));
    let public = serde_json::to_value(parsed).unwrap();
    for field in fields {
        assert!(public.get(field).is_none(), "credential field serialized: {field}");
    }
}

#[test]
fn new_credential_fields_are_consumed_and_redacted() {
    private_fields::<WirelessSecurityProfile>(&[
        "management-protection-key",
        "mschapv2-password",
        "mschapv2-username",
        "static-key-0",
        "static-key-1",
        "static-key-2",
        "static-key-3",
        "static-sta-private-key",
    ]);
    private_fields::<UpgradeMirror>(&["user"]);
    private_fields::<SystemKeymatProvider>(&["hkdf-secret"]);
}

#[test]
fn cap_lists_decode_nonempty_values_and_reject_invalid_addresses() {
    let row: Row = [
        ("caps-man-addresses", "192.0.2.1,2001:db8::1"),
        ("interfaces", "wlan1,wlan2"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    let cap = strict::<WirelessCap>(&row);
    assert_eq!(cap.caps_man_addresses.len(), 2);
    assert_eq!(
        cap.interfaces.iter().map(InterfaceName::as_str).collect::<Vec<_>>(),
        ["wlan1", "wlan2"]
    );
    let mut malformed = row;
    malformed.insert("caps-man-addresses".to_owned(), "invalid-address".to_owned());
    assert!(mikrotik_types::deserialize::<WirelessCap>(&malformed).is_err());
}
