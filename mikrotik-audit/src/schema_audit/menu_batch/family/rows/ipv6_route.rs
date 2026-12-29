// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inactive IPv6 documentation routes with no reachable gateway or management destination.

use super::MenuFamily;

/// Select only owned route clearing and disabled-state controls.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(family, MenuFamily::Ipv6RouteControls)
}

/// Both destinations and the unreachable next hop lie in IPv6 documentation space.
pub(super) fn attributes(name: String, index: usize) -> Vec<(&'static str, String)> {
    vec![
        ("dst-address", format!("2001:db8:{}::/64", 220 + index)),
        ("gateway", "2001:db8:dead::1".into()),
        ("comment", name),
    ]
}

/// No setter or getter is credited merely by registering this fixture.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    matches(family).then(|| vec!["add", "print", "unset", "enable", "disable", "remove"])
}
