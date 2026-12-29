// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordering metadata observed after seeding multiple rows on `RouterOS` v7 CHR.

use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_types::Row;
use mikrotik_types::api::interface::BridgePort;
use mikrotik_types::api::routing::RoutingBfdConfiguration;
use mikrotik_types::api::routing::RoutingCommunityList;
use mikrotik_types::api::routing::RoutingExtendedCommunityList;
use mikrotik_types::api::routing::RoutingFilterNumList;
use mikrotik_types::api::routing::RoutingFilterRule;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use mikrotik_types::api::routing::RoutingLargeCommunityList;
use mikrotik_types::api::routing::RoutingRule;
use mikrotik_types::api::service::MplsInterface;
use mikrotik_types::api::service::MplsLdpAcceptFilter;
use mikrotik_types::api::service::MplsLdpAdvertiseFilter;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;

#[test]
fn ordered_rows_decode_typed_successors_and_reject_invalid_ids() {
    macro_rules! check {
        ($model:ty) => {
            let row: $model = serde_json::from_value(json!({".id": "*1", ".nextid": "*2"})).unwrap();
            assert_eq!(row.next_id.unwrap().to_string(), "*2");
            let last: $model = serde_json::from_value(json!({".id": "*2"})).unwrap();
            assert_eq!(last.next_id, None);
            assert!(serde_json::from_value::<$model>(json!({".nextid": ""})).is_err());
            assert!(serde_json::from_value::<$model>(json!({".nextid": "invalid-id"})).is_err());
        };
    }
    check!(MplsInterface);
    check!(MplsLdpAcceptFilter);
    check!(MplsLdpAdvertiseFilter);
    check!(RoutingBfdConfiguration);
    check!(RoutingFilterRule);
    check!(RoutingRule);
    check!(RoutingCommunityList);
    check!(RoutingLargeCommunityList);
    check!(RoutingExtendedCommunityList);
    check!(RoutingFilterNumList);
    check!(RoutingIsisInterfaceTemplate);
}

/// Captured replies preserve string wire values and mutation-only metadata.
#[derive(Deserialize)]
struct CapturedOrdering {
    router_os_version: String,
    menus: Vec<CapturedMenu>,
}

#[derive(Deserialize)]
struct CapturedMenu {
    command: String,
    before: Vec<Row>,
    moved: Vec<Row>,
    restored: Vec<Row>,
}

fn assert_all_fields_decode<T: DeserializeOwned>(row: &Row) {
    let mut ignored = Vec::new();
    let _: T = deserialize_with_ignored(row, |field| ignored.push(field.to_owned())).unwrap();
    assert!(ignored.is_empty(), "unmodeled wire fields: {ignored:?}");
}

#[test]
fn captured_moves_decode_every_field_in_each_configuration_state() {
    let fixture: CapturedOrdering = serde_json::from_str(include_str!("fixtures/chr-ordering-metadata.json")).unwrap();
    assert_eq!(fixture.router_os_version, "7.24.5");
    assert_eq!(fixture.menus.len(), 7);
    let mut mutation_metadata = 0;
    for menu in fixture.menus {
        assert_eq!(menu.before.len(), 2);
        assert_eq!(menu.moved.len(), 2);
        assert_eq!(menu.restored.len(), 2);
        for row in menu.before.iter().chain(&menu.moved).chain(&menu.restored) {
            match menu.command.as_str() {
                "/routing/filter/rule/print" => assert_all_fields_decode::<RoutingFilterRule>(row),
                "/routing/filter/community-list/print" => assert_all_fields_decode::<RoutingCommunityList>(row),
                "/routing/filter/community-large-list/print" => {
                    assert_all_fields_decode::<RoutingLargeCommunityList>(row);
                }
                "/routing/filter/community-ext-list/print" => {
                    assert_all_fields_decode::<RoutingExtendedCommunityList>(row);
                }
                "/routing/filter/num-list/print" => assert_all_fields_decode::<RoutingFilterNumList>(row),
                "/interface/bridge/port/print" => assert_all_fields_decode::<BridgePort>(row),
                "/routing/isis/interface-template/print" => {
                    assert_all_fields_decode::<RoutingIsisInterfaceTemplate>(row);
                }
                command => panic!("unhandled fixture command: {command}"),
            }
        }
        for row in menu.moved.iter().chain(&menu.restored) {
            mutation_metadata += usize::from(row.contains_key(".nextid"));
        }
    }
    assert!(mutation_metadata >= 14);
}
