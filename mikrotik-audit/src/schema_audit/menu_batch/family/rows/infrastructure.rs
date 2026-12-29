// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned software infrastructure rows on isolated virtual interfaces.

use super::MenuFamily;
/// Families with explicit infrastructure constructors.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::Bonding
            | MenuFamily::SixToFour
            | MenuFamily::Vpls
            | MenuFamily::BridgePort
            | MenuFamily::BridgeMsti
            | MenuFamily::Dot1xClient
            | MenuFamily::Macsec
            | MenuFamily::DnsForwarder
            | MenuFamily::Packing
            | MenuFamily::Socksify
            | MenuFamily::NtpClientServer
            | MenuFamily::GraphingInterface
            | MenuFamily::GraphingResource
    )
}
/// Inactive configurations use two isolated Ethernet ports and private software parents.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::Bonding => vec![
            ("name", name),
            ("slaves", format!("ether{}", 2 + index)),
            ("mode", "active-backup".into()),
            // A disabled v6 bond otherwise starts with the unassignable all-zero runtime MAC.
            ("forced-mac-address", format!("02:00:00:00:FD:{:02X}", 0x90 + index * 2)),
        ],
        MenuFamily::SixToFour => vec![("name", name), ("remote-address", format!("192.0.2.{}", 210 + index))],
        MenuFamily::Vpls => vec![
            ("name", name),
            ("peer", format!("192.0.2.{}", 220 + index)),
            ("vpls-id", format!("64512:{}", 120 + index)),
        ],
        MenuFamily::BridgePort => vec![
            ("bridge", "audit-batch-bridge-port-parent".into()),
            (
                "interface",
                if index == 2 {
                    "audit-batch-bridge-port-sentinel".into()
                } else {
                    format!("ether{}", 2 + index)
                },
            ),
            ("comment", name),
            ("priority", "0x80".into()),
        ],
        MenuFamily::BridgeMsti => vec![
            ("bridge", format!("audit-batch-msti-parent-{index}")),
            ("identifier", "1".into()),
            ("vlan-mapping", "100".into()),
        ],
        MenuFamily::Dot1xClient => vec![
            ("interface", format!("ether{}", 2 + index)),
            ("identity", "audit-client".into()),
            ("eap-methods", "eap-mschapv2".into()),
            ("comment", name),
        ],
        MenuFamily::Macsec => vec![
            ("name", name.clone()),
            ("comment", name),
            ("interface", format!("ether{}", 2 + index)),
            ("profile", format!("audit-batch-macsec-parent-{index}")),
        ],
        MenuFamily::DnsForwarder => vec![("name", name), ("dns-servers", "192.0.2.53".into())],
        MenuFamily::Packing => vec![
            ("interface", format!("audit-batch-packing-parent-{index}")),
            ("packing", "none".into()),
            ("unpacking", "none".into()),
        ],
        MenuFamily::Socksify => vec![
            ("name", name),
            ("port", (10810 + index).to_string()),
            ("socks5-server", "192.0.2.99".into()),
            ("socks5-port", "1080".into()),
        ],
        MenuFamily::NtpClientServer => vec![("address", format!("192.0.2.{}", 123 + index))],
        MenuFamily::GraphingInterface => vec![
            ("interface", format!("ether{}", 2 + index)),
            ("allow-address", "192.0.2.0/24".into()),
            ("store-on-disk", "no".into()),
        ],
        MenuFamily::GraphingResource => vec![
            ("allow-address", format!("192.0.2.{}/32", 10 + index)),
            ("store-on-disk", "no".into()),
        ],
        _ => unreachable!("infrastructure constructors require a matched family"),
    }
}
/// Each set contract selects a positively readable writable property.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    Some(match family {
        MenuFamily::Bonding => vec![("mode", "balance-xor".into())],
        MenuFamily::SixToFour | MenuFamily::Vpls => vec![("mtu", "1400".into())],
        MenuFamily::BridgePort => vec![("priority", "0x40".into())],
        MenuFamily::BridgeMsti => vec![("vlan-mapping", "200".into())],
        MenuFamily::Dot1xClient => vec![("comment", "audit-batch-infrastructure-changed".into())],
        MenuFamily::Macsec => vec![("comment", "audit-batch-infrastructure-changed".into())],
        MenuFamily::DnsForwarder => vec![("name", "audit-batch-infrastructure-changed".into())],
        MenuFamily::Packing => vec![("aggregated-size", "1600".into())],
        MenuFamily::Socksify => vec![("name", "audit-batch-infrastructure-changed".into())],
        MenuFamily::NtpClientServer => vec![("address", "192.0.2.125".into())],
        MenuFamily::GraphingInterface => vec![("allow-address", "192.0.2.128/25".into())],
        MenuFamily::GraphingResource => vec![("store-on-disk", "yes".into())],
        _ => return None,
    })
}
/// Base checked operations precede additional menu-specific capabilities.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    if matches(family) {
        let mut operations = vec!["add", "print", "get", "set", "reset", "remove", "enable", "disable"];
        if matches!(
            family,
            MenuFamily::BridgePort | MenuFamily::Bonding | MenuFamily::SixToFour | MenuFamily::Vpls
        ) {
            operations.push("unset");
        }
        if matches!(
            family,
            MenuFamily::BridgePort | MenuFamily::GraphingInterface | MenuFamily::GraphingResource
        ) {
            operations.extend(["comment", "move"]);
        }
        if matches!(
            family,
            MenuFamily::Socksify
                | MenuFamily::Dot1xClient
                | MenuFamily::Bonding
                | MenuFamily::SixToFour
                | MenuFamily::Vpls
        ) {
            operations.push("comment");
        }
        if family == MenuFamily::Bonding {
            operations.push("monitor-slaves");
        }
        Some(operations)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bond_and_tunnel_fixtures_keep_management_separate_and_use_private_markers() {
        let first = attributes(MenuFamily::Bonding, "audit-bond-first".into(), 0);
        let second = attributes(MenuFamily::Bonding, "audit-bond-second".into(), 1);
        assert!(first.contains(&("forced-mac-address", "02:00:00:00:FD:90".into())));
        assert!(second.contains(&("forced-mac-address", "02:00:00:00:FD:92".into())));
        assert!(first.iter().any(|(key, value)| *key == "slaves" && value == "ether2"));
        assert!(second.iter().any(|(key, value)| *key == "slaves" && value == "ether3"));
        for family in [MenuFamily::SixToFour, MenuFamily::Vpls] {
            let row = attributes(family, "audit-tunnel".into(), 0);
            assert!(row.iter().any(|(key, value)| *key == "name" && value == "audit-tunnel"));
            assert!(
                row.iter()
                    .any(|(key, value)| matches!(*key, "peer" | "remote-address") && value.starts_with("192.0.2."))
            );
            assert!(operations(family).unwrap().contains(&"unset"));
        }
    }

    #[test]
    fn bridge_ports_share_a_private_parent_and_use_distinct_isolated_interfaces() {
        let first = attributes(MenuFamily::BridgePort, "audit-port-first".into(), 0);
        let second = attributes(MenuFamily::BridgePort, "audit-port-second".into(), 1);
        for row in [&first, &second] {
            assert!(
                row.iter()
                    .any(|(key, value)| *key == "bridge" && value == "audit-batch-bridge-port-parent")
            );
            assert!(!row.iter().any(|(key, _)| *key == "hw"));
            assert!(!row.iter().any(|(key, value)| *key == "interface" && value == "ether1"));
        }
        assert!(
            first
                .iter()
                .any(|(key, value)| *key == "interface" && value == "ether2")
        );
        assert!(
            second
                .iter()
                .any(|(key, value)| *key == "interface" && value == "ether3")
        );
        assert!(operations(MenuFamily::BridgePort).unwrap().contains(&"move"));
    }
}
