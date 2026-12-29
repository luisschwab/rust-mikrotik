// SPDX-License-Identifier: MIT OR Apache-2.0

//! Unreferenced `IPsec` configurations, denied TFTP rules, and unused RADIUS servers.

use super::MenuFamily;

/// Only these independent service rows use this constructor registry.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::IpsecModeConfig | MenuFamily::IpsecPolicyGroup | MenuFamily::Tftp | MenuFamily::Radius
    )
}

/// Never reference these configurations from live authentication or file services.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::IpsecModeConfig => vec![("name", name), ("responder", "no".into())],
        MenuFamily::IpsecPolicyGroup => vec![("name", name)],
        MenuFamily::Tftp => vec![
            ("req-filename", name.clone()),
            ("real-filename", name.clone()),
            ("allow", "no".into()),
            ("comment", name),
        ],
        MenuFamily::Radius => vec![
            ("address", format!("192.0.2.{}", 20 + index)),
            ("service", "login".into()),
            ("timeout", "700ms".into()),
            ("comment", name),
        ],
        _ => unreachable!("service row constructors require a matched family"),
    }
}

/// Every setter changes a captured writable property of the owned row.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    Some(match family {
        MenuFamily::IpsecModeConfig => vec![("connection-mark", "audit-batch-mode-mark".into())],
        MenuFamily::IpsecPolicyGroup => vec![("name", "audit-batch-group-renamed".into())],
        MenuFamily::Tftp => vec![("req-filename", "audit-batch-tftp-changed".into())],
        MenuFamily::Radius => vec![("timeout", "500ms".into())],
        _ => return None,
    })
}

/// Unsupported reset/unset/comment replies are retained as exact availability evidence.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    if !matches(family) {
        return None;
    }
    let mut operations = vec!["add", "print", "get", "set", "reset", "remove", "comment", "unset"];
    if family == MenuFamily::IpsecModeConfig {
        operations.extend(["enable", "disable"]);
    }
    if matches!(family, MenuFamily::Tftp | MenuFamily::Radius) {
        operations.extend(["enable", "disable", "move"]);
    }
    Some(operations)
}
