// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reversible ordering of disabled BFD configuration rules on isolated ports.

use super::MenuFamily;

/// Select only the dedicated ordering contract.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(family, MenuFamily::BfdConfigurationOrdering)
}

/// Separate isolated ports make both owned rules distinguishable without sessions.
pub(super) fn attributes(name: String, index: usize) -> Vec<(&'static str, String)> {
    vec![("interfaces", format!("ether{}", 2 + index)), ("comment", name)]
}

/// Every movement must change actual row order and restore the complete static inventory.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    matches(family).then(|| vec!["add", "print", "unset", "move", "remove"])
}
