// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy software routing rules with captured v6 scalar and authentication domains.

use super::MenuFamily;

/// Only these legacy collections use the constructors below.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::LegacyBfdInterface | MenuFamily::LegacyOspfVirtualLink
    )
}

/// Isolated ports and owned disabled transit areas preserve management and built-in rules.
pub(super) fn attributes(family: MenuFamily, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::LegacyBfdInterface => vec![
            ("interface", format!("ether{}", 2 + index)),
            ("interval", "0.2".into()),
            ("min-rx", "0.2".into()),
            ("multiplier", "3".into()),
        ],
        MenuFamily::LegacyOspfVirtualLink => vec![
            ("neighbor-id", format!("192.0.2.{}", 20 + index)),
            ("transit-area", format!("audit-batch-virtual-area-{index}")),
        ],
        _ => unreachable!("legacy routing constructors require a matched family"),
    }
}

/// Captured writable fields; virtual links do not accept hello-interval setters.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    Some(match family {
        MenuFamily::LegacyBfdInterface => vec![("multiplier", "4".into())],
        MenuFamily::LegacyOspfVirtualLink => vec![("use-bfd", "yes".into()), ("authentication", "md5".into())],
        _ => return None,
    })
}

/// Reset and unset retain exact absence or prerequisite failures for each release.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    matches(family).then(|| {
        vec![
            "add", "print", "get", "set", "reset", "remove", "comment", "unset", "enable", "disable",
        ]
    })
}
