// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned policy templates whose reorder cannot affect management traffic or an active peer.

use super::MenuFamily;

/// Restrict the constructor to policy ordering.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(family, MenuFamily::IpsecPolicyOrdering)
}

/// Both templates select documentation networks and remain disabled until removal.
pub(super) fn attributes(name: String, index: usize) -> Vec<(&'static str, String)> {
    vec![
        ("template", "yes".into()),
        ("src-address", format!("198.18.{}.0/24", 210 + index)),
        ("dst-address", format!("198.19.{}.0/24", 210 + index)),
        ("comment", name),
    ]
}

/// Existing policy reads and settings are already covered; require real movement and restoration.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    matches(family).then(|| vec!["add", "print", "move", "remove"])
}
