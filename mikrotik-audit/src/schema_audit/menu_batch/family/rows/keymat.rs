// SPDX-License-Identifier: MIT OR Apache-2.0

//! Software HKDF providers need no external quantum key service.

use super::MenuFamily;

/// Select the owned software provider contract.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(family, MenuFamily::KeymatProvider)
}

/// Exercise only provider operations whose effects can be read back locally.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    matches(family).then(|| vec!["add", "print", "get", "set", "reset", "enable", "disable", "remove"])
}

/// Construct two independent providers with private test input material.
pub(super) fn attributes(name: String, index: usize) -> Vec<(&'static str, String)> {
    vec![
        ("name", name),
        ("type", "hkdf".into()),
        ("key-size", "128".into()),
        ("hkdf-hash", "sha256".into()),
        ("hkdf-secret", if index == 0 { "a5" } else { "5a" }.repeat(32)),
    ]
}

/// Change actual algorithm and output size while preserving the independent peer.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    matches(family).then(|| vec![("hkdf-hash", "sha512".into()), ("key-size", "256".into())])
}
