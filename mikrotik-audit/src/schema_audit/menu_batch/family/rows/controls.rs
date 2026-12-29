// SPDX-License-Identifier: MIT OR Apache-2.0

//! Software control rows use inactive constructors and private selectors.

use super::MenuFamily;

/// Only these menus use this focused constructor registry.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::DhcpRelay
            | MenuFamily::Ipv6Pool
            | MenuFamily::IpsecProfile
            | MenuFamily::KidControl
            | MenuFamily::Vrf
            | MenuFamily::TrafficMonitor
            | MenuFamily::Ipv6Nd
            | MenuFamily::DhcpLease
    )
}

/// No DHCP server, `IPsec` peer, traffic trigger, or allocated pool is required.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::DhcpRelay => vec![
            ("name", name),
            ("interface", "ether2".into()),
            ("dhcp-server", "192.0.2.25".into()),
            ("local-address", format!("192.0.2.{}", 26 + index)),
        ],
        MenuFamily::Ipv6Pool => vec![
            ("name", name),
            ("prefix", format!("2001:db8:{}::/64", 800 + index)),
            ("prefix-length", "72".into()),
        ],
        MenuFamily::IpsecProfile | MenuFamily::KidControl => vec![("name", name)],
        MenuFamily::Vrf => vec![("name", name), ("interfaces", "none".into())],
        MenuFamily::TrafficMonitor => vec![
            ("name", name),
            ("interface", "ether2".into()),
            ("threshold", "1000000".into()),
            ("traffic", "received".into()),
            ("trigger", "above".into()),
            ("on-event", ":local audit 1;".into()),
        ],
        MenuFamily::Ipv6Nd => vec![
            ("interface", if index == 0 { "ether2" } else { "ether1" }.into()),
            ("ra-lifetime", "10m".into()),
        ],
        MenuFamily::DhcpLease => vec![
            ("address", format!("198.18.201.{}", 10 + index)),
            ("mac-address", format!("02:52:00:00:10:{:02x}", 1 + index)),
            ("comment", name),
        ],
        _ => unreachable!("control constructors require a matched family"),
    }
}

/// Comments are not assumed writable on menus lacking a printed comment property.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    Some(match family {
        MenuFamily::DhcpRelay
        | MenuFamily::Ipv6Pool
        | MenuFamily::IpsecProfile
        | MenuFamily::KidControl
        | MenuFamily::Vrf
        | MenuFamily::TrafficMonitor => vec![("name", "audit-batch-control-renamed".into())],
        MenuFamily::Ipv6Nd => vec![("ra-lifetime", "15m".into())],
        MenuFamily::DhcpLease => vec![("comment", "audit-batch-lease-changed".into())],
        _ => return None,
    })
}

/// Constructor/read/change/reset/removal contracts precede additional menu-specific operations.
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
        MenuFamily::DhcpLease | MenuFamily::DhcpRelay | MenuFamily::Ipv6Nd
    ) {
        operations.push("unset");
    }
    if family == MenuFamily::Ipv6Nd {
        operations.push("comment");
    }
    if family == MenuFamily::KidControl {
        operations.extend(["pause", "resume"]);
    }
    Some(operations)
}
