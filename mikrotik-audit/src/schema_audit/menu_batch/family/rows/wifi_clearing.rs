// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disabled Wi-Fi controller rows without a radio or active interface attachment.

use super::MenuFamily;

/// Software configuration remains testable independently of physical radio behavior.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::WifiNetworkClearing
            | MenuFamily::WifiAccessListClearing
            | MenuFamily::WifiProvisioningClearing
            | MenuFamily::WifiMultiPassphraseClearing
    )
}

/// Private comments and disabled state authorize cleanup only of newly returned IDs.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    let mut attributes = match family {
        MenuFamily::WifiNetworkClearing => vec![("ssid", format!("audit-unbound-network-{index}"))],
        MenuFamily::WifiAccessListClearing => vec![
            ("mac-address", format!("02:54:00:00:90:{:02x}", index + 1)),
            ("action", "reject".into()),
        ],
        MenuFamily::WifiProvisioningClearing => vec![
            ("action", "create-disabled".into()),
            ("master-configuration", "audit-batch-wifi-clearing-parent".into()),
        ],
        MenuFamily::WifiMultiPassphraseClearing => vec![
            ("group", format!("audit-batch-wifi-passphrase-{index}")),
            ("passphrase", "AuditFixture4090!".into()),
            ("vlan-id", "4090".into()),
            ("isolation", "yes".into()),
        ],
        _ => unreachable!("Wi-Fi clearing requires a matched family"),
    };
    attributes.push(("comment", name));
    attributes
}

/// Every clear needs its own native grammar and preserved independent peer.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    matches(family).then(|| vec!["add", "print", "unset", "remove"])
}
