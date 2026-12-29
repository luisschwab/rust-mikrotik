// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned software policies and accounts with private parent dependencies.

use super::MenuFamily;

/// Restrict this registry to explicitly declared software fixtures.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::Ipv6DhcpClientOption
            | MenuFamily::Ipv6DhcpServerOption
            | MenuFamily::Ipv6DhcpRelayOption
            | MenuFamily::Ipv6DhcpServerOptionSet
            | MenuFamily::Ipv6NdProxy
            | MenuFamily::IpsecIdentity
            | MenuFamily::HotspotIpBinding
            | MenuFamily::SmbShare
            | MenuFamily::RoutingFilterNumList
            | MenuFamily::RoutingFilterRule
            | MenuFamily::RoutingFilterSelectRule
            | MenuFamily::IsisInstance
            | MenuFamily::IsisInterfaceTemplate
            | MenuFamily::GraphingQueue
            | MenuFamily::UserGroup
            | MenuFamily::User
    )
}
/// Documentation addresses, inactive rows, and private parents avoid live router configuration.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::Ipv6DhcpClientOption => vec![
            ("name", name),
            ("code", (65000 + index).to_string()),
            ("value", "0x0102".into()),
        ],
        MenuFamily::Ipv6DhcpServerOption => vec![
            ("name", name),
            ("code", (65000 + index).to_string()),
            ("value", "0x0102".into()),
        ],
        MenuFamily::Ipv6DhcpRelayOption => vec![
            ("name", name),
            ("code", (65000 + index).to_string()),
            ("value", "0x0102".into()),
            ("only-if-mac-available", "no".into()),
        ],
        MenuFamily::Ipv6DhcpServerOptionSet => vec![
            ("name", name),
            ("options", format!("audit-batch-v6-option-set-parent-{index}")),
        ],
        MenuFamily::Ipv6NdProxy => vec![
            ("address", format!("2001:db8:4090::{}", 90 + index)),
            ("interface", "ether2".into()),
            ("comment", name),
        ],
        MenuFamily::IpsecIdentity => vec![
            ("peer", format!("audit-batch-identity-parent-{index}")),
            ("auth-method", "pre-shared-key".into()),
            ("secret", "public-fixture-only".into()),
            ("remote-id", "ignore".into()),
            ("generate-policy", "no".into()),
            ("comment", name),
        ],
        MenuFamily::HotspotIpBinding => vec![
            ("address", format!("198.18.4.{}", 10 + index)),
            ("type", "bypassed".into()),
            ("comment", name),
        ],
        MenuFamily::SmbShare => vec![("name", name), ("directory", "/pub".into())],
        MenuFamily::RoutingFilterNumList => vec![
            ("list", "audit-batch-num".into()),
            ("range", format!("{}-{}", 64512 + index * 10, 64520 + index * 10)),
            ("comment", name),
        ],
        MenuFamily::RoutingFilterRule => vec![
            ("chain", "audit-batch-filter".into()),
            ("rule", "accept".into()),
            ("comment", name),
        ],
        MenuFamily::RoutingFilterSelectRule => vec![
            ("chain", "audit-batch-select".into()),
            ("do-take", "1".into()),
            ("comment", name),
        ],
        MenuFamily::IsisInstance => vec![
            ("name", name),
            ("afi", "ip".into()),
            ("areas", "49.0001".into()),
            ("system-id", format!("0000.0000.{:04}", 10 + index)),
        ],
        MenuFamily::IsisInterfaceTemplate => vec![
            ("instance", "audit-batch-isis-template-parent-0".into()),
            ("interfaces", format!("ether{}", 2 + index)),
            ("levels", "l1".into()),
            ("comment", name),
        ],
        MenuFamily::GraphingQueue => vec![
            ("simple-queue", format!("audit-batch-graphing-parent-{index}")),
            ("allow-address", "192.0.2.0/24".into()),
            ("store-on-disk", "no".into()),
        ],
        MenuFamily::UserGroup => vec![("name", name)],
        MenuFamily::User => vec![
            ("name", name.clone()),
            ("group", "read".into()),
            ("password", "public-fixture-only".into()),
            // The fresh single guest uses the runner's first isolated management subnet.
            ("address", "10.64.1.0/24".into()),
            ("comment", name),
        ],
        _ => unreachable!("policy constructors require a matched family"),
    }
}
/// A real writable selector provides reversible set and reset transitions.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    Some(match family {
        MenuFamily::Ipv6DhcpClientOption => vec![("name", "audit-batch-policy-changed".into())],
        MenuFamily::Ipv6DhcpServerOption => vec![("name", "audit-batch-policy-changed".into())],
        MenuFamily::Ipv6DhcpRelayOption => vec![("name", "audit-batch-policy-changed".into())],
        MenuFamily::Ipv6DhcpServerOptionSet => vec![("name", "audit-batch-policy-changed".into())],
        MenuFamily::Ipv6NdProxy => vec![("comment", "audit-batch-policy-changed".into())],
        MenuFamily::IpsecIdentity => vec![("comment", "audit-batch-policy-changed".into())],
        MenuFamily::HotspotIpBinding => vec![("comment", "audit-batch-policy-changed".into())],
        MenuFamily::SmbShare => vec![("name", "audit-batch-policy-changed".into())],
        MenuFamily::RoutingFilterNumList => vec![("comment", "audit-batch-policy-changed".into())],
        MenuFamily::RoutingFilterRule => vec![("comment", "audit-batch-policy-changed".into())],
        MenuFamily::RoutingFilterSelectRule => vec![("comment", "audit-batch-policy-changed".into())],
        MenuFamily::IsisInstance => vec![("name", "audit-batch-policy-changed".into())],
        MenuFamily::IsisInterfaceTemplate => vec![("comment", "audit-batch-policy-changed".into())],
        MenuFamily::GraphingQueue => vec![("allow-address", "192.0.2.128/25".into())],
        MenuFamily::UserGroup => vec![("name", "audit-batch-policy-changed".into())],
        MenuFamily::User => vec![("comment", "audit-batch-policy-changed".into())],
        _ => return None,
    })
}
/// Base checked operations precede additional menu-specific capabilities.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    if !matches(family) {
        return None;
    }
    let mut operations = vec!["add", "print", "get", "set", "reset", "remove"];
    if family.supports_disabled() {
        operations.extend(["enable", "disable"]);
    }
    if matches!(
        family,
        MenuFamily::HotspotIpBinding
            | MenuFamily::RoutingFilterNumList
            | MenuFamily::RoutingFilterRule
            | MenuFamily::RoutingFilterSelectRule
            | MenuFamily::IsisInterfaceTemplate
    ) {
        operations.push("move");
    }
    if matches!(
        family,
        MenuFamily::RoutingFilterSelectRule | MenuFamily::IsisInstance | MenuFamily::IsisInterfaceTemplate
    ) {
        operations.push("unset");
    }
    if family == MenuFamily::GraphingQueue {
        operations.extend(["comment", "move"]);
    }
    Some(operations)
}
