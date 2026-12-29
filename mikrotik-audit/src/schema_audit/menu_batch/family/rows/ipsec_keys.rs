// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned key stores use their native constructors and inactive parent peers.

use super::MenuFamily;

/// Select only stored key families.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::IpsecRsaKey | MenuFamily::LegacyIpsecRsaKey | MenuFamily::IpsecPskKey
    )
}

/// Only operations with native owned-row contracts are selected.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    match family {
        MenuFamily::IpsecRsaKey => Some(vec![
            "generate-key",
            "export-pub-key",
            "import",
            "print",
            "get",
            "set",
            "reset",
            "remove",
        ]),
        MenuFamily::LegacyIpsecRsaKey => Some(vec![
            "generate-key",
            "export-pub-key",
            "import",
            "print",
            "get",
            "set",
            "remove",
        ]),
        MenuFamily::IpsecPskKey => Some(vec!["add", "generate", "print", "get", "remove"]),
        _ => None,
    }
}

/// Create unique owned keys and associate PSKs with private disabled peers.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::IpsecRsaKey | MenuFamily::LegacyIpsecRsaKey => vec![("name", name), ("key-size", "2048".into())],
        MenuFamily::IpsecPskKey => vec![
            ("id", name),
            ("peer", format!("audit-batch-psk-parent-{index}")),
            // Native v7.21 heads require 256 decoded bytes; newer heads also accept this size.
            ("key", if index == 0 { "a5" } else { "5a" }.repeat(256)),
        ],
        _ => unreachable!("only matched key families construct rows"),
    }
}

/// Rename only owned RSA keys; PSK setters are unavailable.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    match family {
        MenuFamily::IpsecRsaKey | MenuFamily::LegacyIpsecRsaKey => {
            Some(vec![("name", "audit-batch-rsa-renamed".into())])
        }
        MenuFamily::IpsecPskKey => Some(Vec::new()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_psks_satisfy_native_legacy_minimums_in_decoded_bytes() {
        let captures: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../tests/fixtures/chr-ipsec-psk-key-size-constraints.json"
        ))
        .unwrap();
        let captures = captures.as_array().unwrap();
        assert_eq!(captures.len(), 2);
        for capture in captures {
            assert_eq!(capture["command"], "/ip/ipsec/key/psk/add");
            assert!(
                capture["failure"]["message"]
                    .as_str()
                    .unwrap()
                    .ends_with("at least 256 bytes required")
            );
            for index in 0..2 {
                let fields = attributes(MenuFamily::IpsecPskKey, format!("audit-batch-owned-key-{index}"), index);
                let key = fields.iter().find(|(field, _)| *field == "key").unwrap().1.as_str();
                assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
                assert_eq!(key.len() % 2, 0);
                assert!(key.len() / 2 >= usize::try_from(capture["minimum_key_bytes"].as_u64().unwrap()).unwrap());
            }
        }
    }
}
