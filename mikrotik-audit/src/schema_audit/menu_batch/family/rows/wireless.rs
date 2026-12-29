// SPDX-License-Identifier: MIT OR Apache-2.0

//! Radio-independent legacy wireless configuration contracts.

use super::MenuFamily;

/// Match only legacy software tables, without claiming radio runtime coverage.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::WirelessAccessList | MenuFamily::WirelessConnectList | MenuFamily::WirelessChannel
    )
}

/// Operations selected for actual owned-row postconditions.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    if !matches(family) {
        return None;
    }
    let mut operations = vec![
        "add", "print", "get", "set", "remove", "enable", "disable", "comment", "move",
    ];
    if family == MenuFamily::WirelessAccessList {
        operations.push("unset");
    }
    Some(operations)
}

/// Every fixture uses a private name or locally administered station MAC.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::WirelessAccessList | MenuFamily::WirelessConnectList => vec![
            ("mac-address", format!("02:54:00:00:01:{:02x}", index + 1)),
            ("signal-range", "-120..120".into()),
            ("comment", name),
        ],
        MenuFamily::WirelessChannel => vec![
            ("name", name),
            ("list", format!("audit-wireless-channels-{index}")),
            ("frequency", "2412".into()),
            ("width", "20".into()),
            ("band", "2ghz-b/g/n".into()),
            ("extension-channel", "disabled".into()),
        ],
        _ => unreachable!("only matched wireless families construct rows"),
    }
}

/// Change real policy fields and exercise fractional MHz without nonstandard licensed widths.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    match family {
        MenuFamily::WirelessAccessList => Some(vec![
            ("signal-range", "-90..-30".into()),
            ("forwarding", "no".into()),
            ("allow-signal-out-of-range", "always".into()),
        ]),
        MenuFamily::WirelessConnectList => Some(vec![
            ("signal-range", "-90..-30".into()),
            ("ssid", "audit-wireless.invalid".into()),
        ]),
        MenuFamily::WirelessChannel => Some(vec![("frequency", "2412.5".into())]),
        _ => None,
    }
}
