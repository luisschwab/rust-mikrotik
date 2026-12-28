// SPDX-License-Identifier: MIT OR Apache-2.0

//! DHCP clients and hotspot profiles without live clients or traffic dependencies.

use super::MenuFamily;

/// Restrict these constructors to independent client/profile menus.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(family, MenuFamily::DhcpClient | MenuFamily::HotspotUserProfile)
}

/// Use isolated ports and prevent learned routes, DNS, or NTP from changing management state.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::DhcpClient => vec![
            ("interface", format!("ether{}", 2 + index)),
            ("comment", name),
            ("dhcp-options", String::new()),
            ("add-default-route", "no".into()),
            ("use-peer-dns", "no".into()),
            ("use-peer-ntp", "no".into()),
        ],
        MenuFamily::HotspotUserProfile => vec![
            ("name", name),
            ("idle-timeout", "none".into()),
            ("shared-users", "2".into()),
        ],
        _ => unreachable!("client constructors require a matched family"),
    }
}

/// Readable configuration changes that preserve inactive fixture state.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    match family {
        MenuFamily::DhcpClient => Some(vec![("comment", "audit-batch-dhcp-client-changed".into())]),
        MenuFamily::HotspotUserProfile => Some(vec![("shared-users", "3".into())]),
        _ => None,
    }
}

/// Only known commands belong in the regression matrix; hotspot profiles have no comment command.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    if !matches(family) {
        return None;
    }
    let mut operations = vec!["add", "print", "get", "set", "unset", "remove"];
    if family == MenuFamily::DhcpClient {
        operations.extend(["comment", "enable", "disable"]);
    }
    Some(operations)
}
