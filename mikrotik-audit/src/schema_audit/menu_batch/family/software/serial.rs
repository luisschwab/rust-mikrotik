// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unassigned serial configuration owned by the command audit.

use super::MenuFamily;

/// Private users and terminal names keep built-in login routes untouched.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::SpecialLogin => vec![
            ("user", format!("audit-batch-special-user-{index}")),
            ("port", "*FFFFFFFF".into()),
            ("channel", index.to_string()),
        ],
        MenuFamily::SystemConsole => vec![("term", name), ("channel", index.to_string())],
        _ => unreachable!("caller restricts unassigned serial families"),
    }
}
