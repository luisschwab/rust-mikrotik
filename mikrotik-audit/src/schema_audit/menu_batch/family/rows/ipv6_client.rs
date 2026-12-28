// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disabled `DHCPv6` clients on isolated virtual interfaces, independent of management DHCP.

use super::MenuFamily;

/// Keep `DHCPv6` client ownership separate from response-only bindings.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(family, MenuFamily::Ipv6DhcpClientClearing)
}

/// Use two independent isolated interfaces and private pool names.
pub(super) fn attributes(name: String, index: usize) -> Vec<(&'static str, String)> {
    vec![
        ("interface", format!("ether{}", index + 2)),
        ("request", "prefix".into()),
        ("pool-name", format!("audit-batch-dhcp6-pool-{index}")),
        ("comment", name),
    ]
}

/// Only clearing is new; supporting operations need their own actual assertions.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    matches(family).then(|| vec!["add", "print", "unset", "remove"])
}
