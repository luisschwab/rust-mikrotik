// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disabled network policies and listeners with captured reset transitions.

use super::MenuFamily;

/// Concrete network row constructors handled here.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::BridgeMstOverride
            | MenuFamily::OvpnServerConfiguration
            | MenuFamily::Gmp
            | MenuFamily::ReverseProxy
            | MenuFamily::RoutingRule
            | MenuFamily::RoutingFantasy
    )
}

/// Documentation addresses and isolated ports keep the fixtures local.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::BridgeMstOverride => vec![
            ("interface", format!("ether{}", 2 + index)),
            ("identifier", "1".into()),
            ("comment", name),
        ],
        MenuFamily::OvpnServerConfiguration => vec![
            ("name", name),
            ("port", (11950 + index).to_string()),
            ("mac-address", format!("02:52:00:00:10:{index:02X}")),
        ],
        MenuFamily::RoutingFantasy => vec![
            ("name", name),
            ("dst-address", format!("198.19.{}.0", 30 + index)),
            ("prefix-length", "24".into()),
            ("gateway", "192.0.2.254".into()),
            ("count", "1".into()),
            ("comment", "audit-batch-fantasy".into()),
        ],
        MenuFamily::Gmp => vec![
            ("interfaces", format!("ether{}", 2 + index)),
            ("groups", format!("239.1.2.{}", 10 + index)),
        ],
        MenuFamily::ReverseProxy => vec![
            ("ip-address", format!("192.0.2.{}", 10 + index)),
            ("port", (14043 + index).to_string()),
            ("sni", format!("row{index}.audit.invalid")),
            ("comment", name),
        ],
        MenuFamily::RoutingRule => vec![
            ("src-address", format!("198.19.{}.0/24", 5 + index)),
            ("dst-address", "198.19.90.0/24".into()),
            ("action", "lookup".into()),
            ("table", "main".into()),
            ("comment", name),
        ],
        _ => unreachable!("network constructors require a matched family"),
    }
}

/// Exact reversible readbacks without accepting live traffic.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    Some(match family {
        MenuFamily::BridgeMstOverride => vec![("internal-path-cost", "33333".into())],
        MenuFamily::OvpnServerConfiguration => vec![("max-mtu", "1400".into())],
        MenuFamily::RoutingFantasy => vec![("count", "2".into())],
        MenuFamily::Gmp => vec![("groups", "239.1.2.40".into())],
        MenuFamily::ReverseProxy => vec![("port", "14050".into())],
        MenuFamily::RoutingRule => vec![
            ("src-address", "198.19.8.0/24".into()),
            ("min-prefix", "8".into()),
            ("routing-mark", "main".into()),
        ],
        _ => return None,
    })
}

/// Include explicit comment commands and release-local absence.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    if !matches(family) {
        return None;
    }
    let mut operations = vec![
        "add", "print", "get", "set", "reset", "remove", "enable", "disable", "comment", "unset",
    ];
    if family == MenuFamily::RoutingFantasy {
        operations.retain(|operation| *operation != "unset");
    }
    if family == MenuFamily::RoutingRule {
        operations.push("move");
    }
    Some(operations)
}
