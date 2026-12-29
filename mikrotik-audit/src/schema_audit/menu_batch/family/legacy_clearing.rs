// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disabled legacy rows and exact release-local clearing choices.

use super::MenuFamily;

/// Indexed console grammars keep unrelated legacy contracts independent.
pub(in crate::schema_audit::menu_batch) const COUNT: usize = 12;

/// Every candidate comes from saved native v6 property completion.
pub(in crate::schema_audit::menu_batch) const fn serial_choice(
    family: MenuFamily,
) -> Option<(usize, &'static [&'static str])> {
    match family {
        MenuFamily::LegacyBgpPeerClearing => Some((0, &["max-prefix-limit"])),
        MenuFamily::LegacyRoutingFilterClearing => Some((1, &["prefix"])),
        MenuFamily::LegacyPrefixListClearing => Some((2, &["prefix-length"])),
        MenuFamily::UpnpInterfaceClearing => Some((3, &["forced-ip"])),
        MenuFamily::CapsManAccessListClearing => Some((4, &["vlan-id"])),
        MenuFamily::TrafficRawPacketTemplate => Some((5, &["port"])),
        MenuFamily::TrafficGeneratorStream => Some((6, &["port"])),
        MenuFamily::LegacyRouteVrfClearing => Some((7, &["export-route-targets"])),
        MenuFamily::LegacyBgpVplsClearing => Some((8, &["export-route-targets"])),
        MenuFamily::LegacyCiscoBgpVplsClearing => Some((9, &["export-route-targets"])),
        MenuFamily::CapsManInterfaceClearing => Some((10, &["channel.frequency"])),
        MenuFamily::BridgeHostClearing => Some((11, &["vid"])),
        _ => None,
    }
}

/// Constructor families are separate from reused traffic template implementations.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::LegacyBgpPeerClearing
            | MenuFamily::LegacyRouteVrfClearing
            | MenuFamily::LegacyBgpVplsClearing
            | MenuFamily::LegacyCiscoBgpVplsClearing
            | MenuFamily::LegacyRoutingFilterClearing
            | MenuFamily::LegacyPrefixListClearing
            | MenuFamily::UpnpInterfaceClearing
            | MenuFamily::CapsManAccessListClearing
            | MenuFamily::CapsManInterfaceClearing
            | MenuFamily::BridgeHostClearing
    )
}

/// Unbound chains, documentation peers, and isolated interfaces prevent management effects.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::LegacyRouteVrfClearing => vec![
            ("routing-mark", name.clone()),
            ("comment", name),
            ("interfaces", format!("ether{}", index + 2)),
            ("route-distinguisher", format!("64514:{}", 210 + index)),
        ],
        MenuFamily::LegacyBgpVplsClearing => vec![
            ("name", name),
            ("route-distinguisher", format!("64514:{}", 230 + index)),
            ("site-id", (index + 1).to_string()),
            ("bridge-horizon", (4090 + index).to_string()),
        ],
        MenuFamily::LegacyCiscoBgpVplsClearing => vec![
            ("name", name),
            ("route-distinguisher", format!("64514:{}", 250 + index)),
            ("vpls-id", format!("64514:{}", 270 + index)),
            ("l2router-id", format!("192.0.2.{}", 150 + index)),
            ("bridge-horizon", (4090 + index).to_string()),
        ],
        MenuFamily::LegacyBgpPeerClearing => vec![
            ("name", name),
            ("remote-address", format!("192.0.2.{}", 180 + index)),
            ("remote-as", "64514".into()),
        ],
        MenuFamily::LegacyRoutingFilterClearing | MenuFamily::LegacyPrefixListClearing => vec![
            ("chain", format!("audit-unbound-clear-{index}")),
            ("action", "discard".into()),
            ("prefix", format!("198.18.{}.0/24", 210 + index)),
            ("comment", name),
        ],
        MenuFamily::UpnpInterfaceClearing => vec![
            ("interface", format!("ether{}", index + 2)),
            ("type", "external".into()),
        ],
        MenuFamily::BridgeHostClearing => vec![
            ("bridge", format!("audit-batch-fdb-bridge-parent-{index}")),
            ("interface", format!("audit-batch-fdb-tunnel-parent-{index}")),
            ("mac-address", format!("02:54:00:00:91:{:02x}", index + 1)),
            ("vid", (4090 + index).to_string()),
        ],
        MenuFamily::CapsManInterfaceClearing => vec![
            ("name", name.clone()),
            ("configuration.ssid", name),
            ("radio-mac", format!("02:54:00:00:90:{:02x}", index + 1)),
        ],
        MenuFamily::CapsManAccessListClearing => vec![
            ("mac-address", format!("02:54:00:00:80:{:02x}", index + 1)),
            ("action", "reject".into()),
            ("vlan-mode", "use-tag".into()),
            ("comment", name),
        ],
        _ => unreachable!("legacy clearing constructors require a matched family"),
    }
}

/// Supporting operations receive execution credit only after actual native assertions.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    if family == MenuFamily::CapsManInterfaceClearing {
        Some(vec!["add", "print", "unset", "enable", "disable", "remove"])
    } else {
        matches(family).then(|| vec!["add", "print", "unset", "remove"])
    }
}

/// Native clearing probes stay beside their constructors and literal grammar choices.
pub(super) const fn unset_value(family: MenuFamily) -> Option<(&'static str, &'static str)> {
    Some(match family {
        MenuFamily::LegacyBgpPeerClearing => ("max-prefix-limit", "4090"),
        MenuFamily::LegacyRouteVrfClearing
        | MenuFamily::LegacyBgpVplsClearing
        | MenuFamily::LegacyCiscoBgpVplsClearing => ("export-route-targets", "64514:4091"),
        MenuFamily::LegacyRoutingFilterClearing => ("prefix", "198.19.210.0/24"),
        MenuFamily::LegacyPrefixListClearing => ("prefix-length", "24-28"),
        MenuFamily::UpnpInterfaceClearing => ("forced-ip", "203.0.113.129"),
        MenuFamily::CapsManAccessListClearing => ("vlan-id", "4091"),
        MenuFamily::CapsManInterfaceClearing => ("channel.frequency", "5180"),
        MenuFamily::BridgeHostClearing => ("vid", "4092"),
        MenuFamily::TrafficRawPacketTemplate => ("port", "audit-batch-raw-port-parent-0"),
        MenuFamily::TrafficGeneratorStream => ("port", "audit-batch-stream-port-parent-1"),
        _ => return None,
    })
}
