// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent address, DHCP, routing, script, and memory-action row constructors.
mod bfd_ordering;
mod bgp_clearing;
mod clients;
mod controls;
mod infrastructure;
mod ipsec_keys;
mod ipsec_policy;
mod ipv6_client;
mod ipv6_route;
mod keymat;
mod legacy_routing;
mod network;
mod policies;
mod services;
mod templates;
mod wifi_clearing;
mod wireless;

use super::MenuFamily;
use super::legacy_clearing;

/// Forward the focused operation registry without exposing its private module.
pub(super) fn control_operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    legacy_clearing::operations(family)
        .or_else(|| ipv6_client::operations(family))
        .or_else(|| wifi_clearing::operations(family))
        .or_else(|| ipv6_route::operations(family))
        .or_else(|| bgp_clearing::operations(family))
        .or_else(|| bfd_ordering::operations(family))
        .or_else(|| clients::operations(family))
        .or_else(|| ipsec_keys::operations(family))
        .or_else(|| keymat::operations(family))
        .or_else(|| ipsec_policy::operations(family))
        .or_else(|| wireless::operations(family))
        .or_else(|| legacy_routing::operations(family))
        .or_else(|| services::operations(family))
        .or_else(|| network::operations(family))
        .or_else(|| templates::operations(family))
        .or_else(|| infrastructure::operations(family))
        .or_else(|| policies::operations(family))
        .or_else(|| controls::operations(family))
}

/// Keep these constructors separate from interfaces and dependency-bearing policies.
pub(super) const fn matches(family: MenuFamily) -> bool {
    if legacy_clearing::matches(family)
        || ipv6_client::matches(family)
        || wifi_clearing::matches(family)
        || ipv6_route::matches(family)
        || bgp_clearing::matches(family)
        || bfd_ordering::matches(family)
        || clients::matches(family)
        || ipsec_keys::matches(family)
        || keymat::matches(family)
        || ipsec_policy::matches(family)
        || wireless::matches(family)
        || legacy_routing::matches(family)
        || services::matches(family)
        || controls::matches(family)
        || policies::matches(family)
        || infrastructure::matches(family)
        || templates::matches(family)
        || network::matches(family)
    {
        return true;
    }
    matches!(
        family,
        MenuFamily::Ipv4Address
            | MenuFamily::Ipv6Address
            | MenuFamily::DhcpClientOption
            | MenuFamily::DhcpServerOption
            | MenuFamily::DhcpServerOptionSet
            | MenuFamily::RoutingTable
            | MenuFamily::Script
            | MenuFamily::LoggingAction
    )
}

/// Restrict constructor addresses and source text to public, inactive fixture values.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    if legacy_clearing::matches(family) {
        return legacy_clearing::attributes(family, name, index);
    }
    if ipv6_client::matches(family) {
        return ipv6_client::attributes(name, index);
    }
    if wifi_clearing::matches(family) {
        return wifi_clearing::attributes(family, name, index);
    }
    if ipv6_route::matches(family) {
        return ipv6_route::attributes(name, index);
    }
    if bgp_clearing::matches(family) {
        return bgp_clearing::attributes(family, name, index);
    }
    if bfd_ordering::matches(family) {
        return bfd_ordering::attributes(name, index);
    }
    if ipsec_policy::matches(family) {
        return ipsec_policy::attributes(name, index);
    }
    if clients::matches(family) {
        return clients::attributes(family, name, index);
    }
    if keymat::matches(family) {
        return keymat::attributes(name, index);
    }
    if ipsec_keys::matches(family) {
        return ipsec_keys::attributes(family, name, index);
    }
    if wireless::matches(family) {
        return wireless::attributes(family, name, index);
    }
    if legacy_routing::matches(family) {
        return legacy_routing::attributes(family, index);
    }
    if services::matches(family) {
        return services::attributes(family, name, index);
    }
    if network::matches(family) {
        return network::attributes(family, name, index);
    }
    if templates::matches(family) {
        return templates::attributes(family, name, index);
    }
    if infrastructure::matches(family) {
        return infrastructure::attributes(family, name, index);
    }
    if policies::matches(family) {
        return policies::attributes(family, name, index);
    }
    if controls::matches(family) {
        return controls::attributes(family, name, index);
    }
    match family {
        MenuFamily::Ipv4Address => vec![
            ("address", format!("198.18.200.{}/32", 10 + index)),
            ("interface", "ether2".into()),
            ("comment", name),
        ],
        MenuFamily::Ipv6Address => vec![
            ("address", format!("2001:db8:200::{}/128", 10 + index)),
            ("interface", "ether2".into()),
            ("advertise", "no".into()),
            ("comment", name),
        ],
        MenuFamily::DhcpClientOption | MenuFamily::DhcpServerOption => vec![
            ("name", name),
            ("code", (200 + index).to_string()),
            ("value", "0x0102".into()),
        ],
        MenuFamily::DhcpServerOptionSet => vec![
            ("name", name),
            ("options", format!("audit-batch-option-set-parent-{index}")),
        ],
        MenuFamily::RoutingTable => vec![("name", name)],
        MenuFamily::Script => vec![
            ("name", name),
            ("source", ":local audit 1;".into()),
            ("policy", "read,write,test".into()),
        ],
        MenuFamily::LoggingAction => vec![
            ("name", name.replace('-', "")),
            ("target", "memory".into()),
            ("memory-lines", "32".into()),
        ],
        _ => unreachable!("row constructors require a matched family"),
    }
}

/// These menus change a real writable property without borrowing a comment capability.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    if let Some(changes) = clients::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = keymat::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = ipsec_keys::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = wireless::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = legacy_routing::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = services::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = network::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = templates::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = infrastructure::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = policies::changes(family) {
        return Some(changes);
    }
    if let Some(changes) = controls::changes(family) {
        return Some(changes);
    }
    match family {
        MenuFamily::Script
        | MenuFamily::RoutingTable
        | MenuFamily::DhcpClientOption
        | MenuFamily::DhcpServerOption
        | MenuFamily::DhcpServerOptionSet => Some(vec![("name", "audit-batch-renamed".into())]),
        MenuFamily::LoggingAction => Some(vec![("memory-lines", "48".into())]),
        _ => None,
    }
}
