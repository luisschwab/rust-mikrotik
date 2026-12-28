// SPDX-License-Identifier: MIT OR Apache-2.0

//! Optional-field clearing on disabled templates without dependent BGP connections.

use super::MenuFamily;

/// Keep clearing separate from the linked-peer session fixture.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::BgpTemplateClearing | MenuFamily::BgpInstanceClearing | MenuFamily::BgpConnectionClearing
    )
}

/// An owned name and private AS identify each disabled, unreferenced template.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    if family == MenuFamily::BgpConnectionClearing {
        vec![
            ("name", name),
            ("instance", "audit-batch-bgp-connection-clearing-parent".into()),
            ("remote.address", format!("192.0.2.{}/32", 240 + index)),
            ("remote.as", "64515".into()),
            ("local.role", "ebgp".into()),
        ]
    } else {
        let mut attributes = vec![("name", name), ("as", "64514".into())];
        if family == MenuFamily::BgpInstanceClearing {
            attributes.push(("router-id", format!("192.0.2.{}", 230 + index)));
        }
        attributes
    }
}

/// Clearing requires the native advertised grammar and a state postcondition.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    matches(family).then(|| vec!["add", "print", "unset", "remove"])
}
