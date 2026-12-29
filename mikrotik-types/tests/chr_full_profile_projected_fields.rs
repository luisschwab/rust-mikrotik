// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native projected fields from full v7 profiles are decoded without ignored properties.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgeVlan;
use mikrotik_types::api::interface::InterfacePppoeServerServer;
use mikrotik_types::api::interface::L2tpEtherInterface;
use mikrotik_types::api::interface::VrrpInterface;
use mikrotik_types::api::ip::HotspotProfile;
use mikrotik_types::api::ip::HotspotServer;
use mikrotik_types::api::ip::HotspotUserProfile;
use mikrotik_types::api::ip::IpMediaSettings;
use mikrotik_types::api::ip::Ipv6DhcpServer;
use mikrotik_types::api::ip::Ipv6DhcpServerBinding;
use mikrotik_types::api::routing::RoutingIgmpProxyInterface;
use mikrotik_types::api::service::CertificateBuiltin;
use mikrotik_types::api::service::CertificateScepRequest;
use mikrotik_types::api::service::Port;
use mikrotik_types::api::system::SystemPackageLocalUpdateMirror;
use mikrotik_types::api::tool::Sms;
use mikrotik_types::api::tool::Sniffer;
use mikrotik_types::deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[path = "support/command_row.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) -> T {
    let mut ignored = Vec::new();
    let value = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
    value
}

#[test]
fn native_projected_gap_fields_decode_on_every_captured_endpoint() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-full-profile-projected-field-gaps.json")).unwrap();
    assert_eq!(captures.len(), 17);
    for capture in captures {
        match capture.command.as_str() {
            "/certificate/builtin/print" => {
                strict::<CertificateBuiltin>(&capture.row);
            }
            "/certificate/scep-server/requests/print" => {
                strict::<CertificateScepRequest>(&capture.row);
            }
            "/interface/bridge/vlan/print" => {
                strict::<BridgeVlan>(&capture.row);
            }
            "/interface/l2tp-ether/print" => {
                strict::<L2tpEtherInterface>(&capture.row);
            }
            "/interface/pppoe-server/server/print" => {
                strict::<InterfacePppoeServerServer>(&capture.row);
            }
            "/interface/vrrp/print" => {
                strict::<VrrpInterface>(&capture.row);
            }
            "/ip/hotspot/print" => {
                strict::<HotspotServer>(&capture.row);
            }
            "/ip/hotspot/profile/print" => {
                strict::<HotspotProfile>(&capture.row);
            }
            "/ip/hotspot/user/profile/print" => {
                strict::<HotspotUserProfile>(&capture.row);
            }
            "/ip/media/settings/print" => {
                strict::<IpMediaSettings>(&capture.row);
            }
            "/ipv6/dhcp-server/print" => {
                strict::<Ipv6DhcpServer>(&capture.row);
            }
            "/ipv6/dhcp-server/binding/print" => {
                strict::<Ipv6DhcpServerBinding>(&capture.row);
            }
            "/port/print" => {
                strict::<Port>(&capture.row);
            }
            "/routing/igmp-proxy/interface/print" => {
                strict::<RoutingIgmpProxyInterface>(&capture.row);
            }
            "/system/package/local-update/mirror/print" => {
                strict::<SystemPackageLocalUpdateMirror>(&capture.row);
            }
            "/tool/sms/print" => {
                strict::<Sms>(&capture.row);
            }
            "/tool/sniffer/print" => {
                strict::<Sniffer>(&capture.row);
            }
            command => panic!("unexpected projected capture {command}"),
        }
    }
}

fn private_fields<T: DeserializeOwned + Serialize + core::fmt::Debug>(fields: &[&str]) {
    let raw: Row = fields
        .iter()
        .map(|field| ((*field).into(), "owned-private-program-token".into()))
        .collect();
    let row: T = strict(&raw);
    assert!(!format!("{row:?}").contains("owned-private-program-token"));
    let serialized = serde_json::to_value(row).unwrap();
    for field in fields {
        assert!(serialized.get(field).is_none());
    }
}

#[test]
fn new_credentials_and_vrrp_programs_are_private_in_debug_and_snapshots() {
    private_fields::<VrrpInterface>(&["password", "on-backup", "on-master", "on-fail"]);
    private_fields::<L2tpEtherInterface>(&["ipsec-secret"]);
    private_fields::<Sms>(&["secret", "sim-pin"]);
    private_fields::<SystemPackageLocalUpdateMirror>(&["password"]);
}

#[test]
fn projected_empty_lists_and_numbers_remain_distinct_from_malformed_values() {
    let raw = Row::from([
        ("filter-cpu".into(), String::new()),
        ("filter-vlan".into(), String::new()),
    ]);
    let sniffer: Sniffer = strict(&raw);
    assert!(sniffer.filter_cpu.is_none());
    assert!(sniffer.filter_vlan.is_empty());
    for (field, wire) in [
        ("filter-cpu", "-1"),
        ("filter-vlan", "bad"),
        ("filter-dst-ip-address", "invalid"),
    ] {
        assert!(deserialize::<Sniffer>(&Row::from([(field.into(), wire.into())])).is_err());
    }
    assert!(
        deserialize::<RoutingIgmpProxyInterface>(&Row::from([("alternative-subnets".into(), "invalid".into())]))
            .is_err()
    );
}
