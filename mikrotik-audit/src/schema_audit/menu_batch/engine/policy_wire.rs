// SPDX-License-Identifier: MIT OR Apache-2.0

//! User-group policy getters expand denied permissions and use different separators.

use std::collections::BTreeSet;

use crate::schema_audit::menu_batch::MenuFamily;

/// Boolean columns use different setter and print spellings on these captured menus.
pub(super) fn boolean_matches(family: MenuFamily, field: &str, actual: &str, expected: &str) -> bool {
    matches!(
        (family, field),
        (MenuFamily::WifiMultiPassphraseClearing, "isolation")
            | (MenuFamily::Ipv6DhcpRelayOption, "only-if-mac-available")
            | (MenuFamily::WirelessAccessList, "forwarding")
            | (MenuFamily::IpsecModeConfig, "responder")
            | (MenuFamily::Tftp, "allow")
            | (MenuFamily::LegacyOspfVirtualLink, "use-bfd")
            | (
                MenuFamily::GraphingQueue | MenuFamily::GraphingInterface | MenuFamily::GraphingResource,
                "store-on-disk"
            )
    ) && matches!((actual, expected), ("true", "yes") | ("false", "no"))
}

/// Require the exact allowed permission set and every explicitly requested denial.
pub(super) fn group_matches(actual: &str, expected: &str) -> bool {
    let actual: BTreeSet<_> = actual.split([';', ',']).filter(|item| !item.is_empty()).collect();
    let expected: BTreeSet<_> = expected.split([';', ',']).filter(|item| !item.is_empty()).collect();
    actual
        .iter()
        .filter(|item| !item.starts_with('!'))
        .eq(expected.iter().filter(|item| !item.starts_with('!')))
        && expected
            .iter()
            .filter(|item| item.starts_with('!'))
            .all(|item| actual.contains(item))
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    use super::super::family_wire_matches;
    use super::*;

    #[test]
    fn native_resource_graph_rows_use_boolean_wire_values() {
        let captures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/chr-graphing-resource-boolean-rows.json"
        ))
        .unwrap();
        let captures = captures.as_array().unwrap();
        assert_eq!(captures.len(), 3);
        for capture in captures {
            assert_eq!(capture["command"], "/tool/graphing/resource/print");
            let row = &capture["row"];
            assert_eq!(row["store-on-disk"], "false");
            let actual = row["store-on-disk"].as_str().unwrap();
            assert!(boolean_matches(
                MenuFamily::GraphingResource,
                "store-on-disk",
                actual,
                "no"
            ));
            assert!(!boolean_matches(
                MenuFamily::GraphingResource,
                "store-on-disk",
                actual,
                "yes"
            ));
            assert!(!boolean_matches(
                MenuFamily::GraphingResource,
                "allow-address",
                actual,
                "no"
            ));
        }
    }

    #[derive(Deserialize)]
    struct Capture {
        command: String,
        completion: Row,
    }

    #[test]
    fn captured_group_getters_preserve_exact_allowed_permissions() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../mikrotik-types/tests/fixtures/chr-user-group-policy-scalars.json"
        )))
        .unwrap();
        assert_eq!(captures.len(), 3);
        for capture in captures {
            assert_eq!(capture.command, "/user/group/get");
            let value = capture.completion.get("ret").unwrap();
            assert!(group_matches(value, "read,api,test"));
            assert!(!group_matches(value, "read,api"));
            assert!(!group_matches(value, "read,api,test,write"));
            assert!(!group_matches(&format!("{value};write"), "read,api,test"));
            assert!(!group_matches(value, "read,api,test,!read"));
        }
    }

    #[test]
    fn captured_header_stack_getters_preserve_packet_layer_order() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../mikrotik-types/tests/fixtures/chr-traffic-header-stack-scalars.json"
        )))
        .unwrap();
        assert_eq!(captures.len(), 3);
        for capture in captures {
            assert_eq!(capture.command, "/tool/traffic-generator/packet-template/get");
            let value = capture.completion.get("ret").unwrap();
            assert!(family_wire_matches(
                MenuFamily::TrafficPacketTemplate,
                "header-stack",
                value,
                "mac,ip,udp"
            ));
            assert!(!family_wire_matches(
                MenuFamily::TrafficPacketTemplate,
                "header-stack",
                value,
                "ip,mac,udp"
            ));
            assert!(!family_wire_matches(
                MenuFamily::TrafficPacketTemplate,
                "header-stack",
                value,
                "mac,ip"
            ));
            assert!(!family_wire_matches(
                MenuFamily::Script,
                "header-stack",
                value,
                "mac,ip,udp"
            ));
        }
    }

    #[test]
    fn captured_wireguard_keepalive_getter_preserves_the_exact_interval() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../mikrotik-types/tests/fixtures/chr-wireguard-keepalive-scalars.json"
        )))
        .unwrap();
        assert_eq!(captures.len(), 1);
        let value = captures[0].completion.get("ret").unwrap();
        assert!(family_wire_matches(
            MenuFamily::WireGuardPeer,
            "persistent-keepalive",
            value,
            "25s"
        ));
        assert!(!family_wire_matches(
            MenuFamily::WireGuardPeer,
            "persistent-keepalive",
            value,
            "26s"
        ));
        assert!(!family_wire_matches(
            MenuFamily::Script,
            "persistent-keepalive",
            value,
            "25s"
        ));
    }

    #[test]
    fn native_radius_timeout_getters_compare_only_the_duration_domain() {
        #[derive(Deserialize)]
        struct TimeoutCapture {
            property: String,
            printed: String,
            scalar: String,
        }
        let captures: Vec<TimeoutCapture> = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/chr-radius-timeout-scalars.json"
        ))
        .unwrap();
        assert_eq!(captures.len(), 2);
        for capture in captures {
            assert!(family_wire_matches(
                MenuFamily::Radius,
                &capture.property,
                &capture.scalar,
                &capture.printed
            ));
            assert!(!family_wire_matches(
                MenuFamily::Radius,
                &capture.property,
                "2s",
                &capture.printed
            ));
            assert!(!family_wire_matches(
                MenuFamily::Radius,
                "realm",
                &capture.scalar,
                &capture.printed
            ));
            assert!(!family_wire_matches(
                MenuFamily::IpsecPolicyGroup,
                &capture.property,
                &capture.scalar,
                &capture.printed
            ));
        }
        assert!(boolean_matches(MenuFamily::IpsecModeConfig, "responder", "false", "no"));
        assert!(boolean_matches(MenuFamily::Tftp, "allow", "false", "no"));
        assert!(!boolean_matches(MenuFamily::Radius, "realm", "false", "no"));
    }
}
