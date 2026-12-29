// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native software policy constructors retain every observed API field.

use std::collections::BTreeSet;

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::ip::HotspotIpBinding;
use mikrotik_types::api::ip::IpsecIdentity;
use mikrotik_types::api::ip::IpsecPeer;
use mikrotik_types::api::ip::Ipv6DhcpClientOption;
use mikrotik_types::api::ip::Ipv6DhcpRelayOption;
use mikrotik_types::api::ip::Ipv6DhcpServerOption;
use mikrotik_types::api::ip::Ipv6DhcpServerOptionSet;
use mikrotik_types::api::ip::Ipv6NdProxy;
use mikrotik_types::api::ip::SmbShare;
use mikrotik_types::api::queue::SimpleQueue;
use mikrotik_types::api::routing::RoutingFilterNumList;
use mikrotik_types::api::routing::RoutingFilterRule;
use mikrotik_types::api::routing::RoutingFilterSelectRule;
use mikrotik_types::api::routing::RoutingIsisInstance;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use mikrotik_types::api::tool::ToolGraphingQueue;
use mikrotik_types::api::user::User;
use mikrotik_types::api::user::UserGroup;
use serde::de::DeserializeOwned;

#[path = "support/command_rows.rs"]
mod capture;
use capture::Capture;

fn strict<T: DeserializeOwned>(row: &Row) {
    let mut ignored = Vec::new();
    let _: T = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "{ignored:?}");
}

#[test]
fn captured_policy_rows_are_strictly_typed_on_v6_and_v7() {
    let captures: Vec<Capture> =
        serde_json::from_str(include_str!("fixtures/chr-owned-policy-row-families.json")).unwrap();
    let mut menus = BTreeSet::new();
    for capture in captures {
        assert!(!capture.rows.is_empty());
        menus.insert(capture.command.clone());
        for row in capture.rows {
            match capture.command.as_str() {
                "/ipv6/dhcp-client/option/print" => strict::<Ipv6DhcpClientOption>(&row),
                "/ipv6/dhcp-server/option/print" => strict::<Ipv6DhcpServerOption>(&row),
                "/ipv6/dhcp-relay/option/print" => strict::<Ipv6DhcpRelayOption>(&row),
                "/ipv6/dhcp-server/option/sets/print" => strict::<Ipv6DhcpServerOptionSet>(&row),
                "/ipv6/nd/proxy/print" => strict::<Ipv6NdProxy>(&row),
                "/ip/ipsec/identity/print" => strict::<IpsecIdentity>(&row),
                "/ip/hotspot/ip-binding/print" => strict::<HotspotIpBinding>(&row),
                "/ip/smb/shares/print" => strict::<SmbShare>(&row),
                "/routing/filter/num-list/print" => strict::<RoutingFilterNumList>(&row),
                "/routing/filter/rule/print" => strict::<RoutingFilterRule>(&row),
                "/routing/filter/select-rule/print" => strict::<RoutingFilterSelectRule>(&row),
                "/routing/isis/instance/print" => strict::<RoutingIsisInstance>(&row),
                "/routing/isis/interface-template/print" => strict::<RoutingIsisInterfaceTemplate>(&row),
                "/tool/graphing/queue/print" => strict::<ToolGraphingQueue>(&row),
                "/user/group/print" => strict::<UserGroup>(&row),
                "/user/print" => strict::<User>(&row),
                _ => panic!("unexpected fixture endpoint"),
            }
        }
    }
    assert_eq!(menus.len(), 16);
}

#[test]
fn post_quantum_peer_secrets_decode_without_public_exposure() {
    let secret = "private-peer-key-fixture";
    let peer: IpsecPeer = deserialize_with_ignored(
        &Row::from([
            ("name".into(), "audit-private-peer".into()),
            ("ppk-secret".into(), secret.into()),
        ]),
        |field| panic!("unexpected field {field}"),
    )
    .unwrap();
    assert_eq!(peer.ppk_secret.as_ref().unwrap().expose_secret(), secret);
    assert!(!format!("{peer:?}").contains(secret));
    assert!(serde_json::to_value(peer).unwrap().get("ppk-secret").is_none());
}

#[test]
fn captured_parent_rows_retain_new_peer_fields_without_ignored_data() {
    let captures: Vec<Capture> = serde_json::from_str(include_str!("fixtures/chr-owned-policy-parents.json")).unwrap();
    let mut menus = BTreeSet::new();
    for capture in captures {
        menus.insert(capture.command.clone());
        for row in capture.rows {
            match capture.command.as_str() {
                "/ip/ipsec/peer/print" => strict::<IpsecPeer>(&row),
                "/ipv6/dhcp-server/option/print" => strict::<Ipv6DhcpServerOption>(&row),
                "/routing/isis/instance/print" => strict::<RoutingIsisInstance>(&row),
                "/queue/simple/print" => strict::<SimpleQueue>(&row),
                _ => panic!("unexpected parent endpoint"),
            }
        }
    }
    assert_eq!(menus.len(), 4);
}
