// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inactive traffic templates and owned tunnel peers never start a traffic generator.

use super::MenuFamily;
/// Explicit software template constructors.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::TrafficGeneratorPort
            | MenuFamily::TrafficPacketTemplate
            | MenuFamily::TrafficRawPacketTemplate
            | MenuFamily::TrafficGeneratorStream
            | MenuFamily::WireGuardPeer
    )
}
/// Documentation packets and private parents remain confined to unused interfaces.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::TrafficGeneratorPort => vec![("name", name), ("interface", format!("ether{}", 2 + index))],
        MenuFamily::TrafficPacketTemplate => vec![
            ("name", name),
            ("header-stack", "mac,ip,udp".into()),
            ("ip-src", "192.0.2.1".into()),
            ("ip-dst", "192.0.2.2".into()),
            ("port", format!("audit-batch-packet-port-parent-{index}")),
        ],
        MenuFamily::TrafficRawPacketTemplate => vec![
            ("name", name),
            ("header", "00112233445566778899aabb0800".into()),
            ("data", "incrementing".into()),
        ],
        MenuFamily::TrafficGeneratorStream => vec![
            ("name", name),
            ("port", format!("audit-batch-stream-port-parent-{index}")),
            ("tx-template", format!("audit-batch-stream-template-parent-{index}")),
            ("pps", "1".into()),
            ("packet-size", "64".into()),
        ],
        MenuFamily::WireGuardPeer => vec![
            ("interface", format!("audit-batch-wireguard-peer-parent-{index}")),
            ("public-key", "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=".into()),
            ("allowed-address", "198.19.3.0/24".into()),
            ("endpoint-address", "192.0.2.2".into()),
            ("endpoint-port", "14090".into()),
            ("persistent-keepalive", "25s".into()),
            ("comment", name),
        ],
        _ => unreachable!("template constructors require a matched family"),
    }
}
/// Writable row labels provide reversible set operations without generating traffic.
pub(super) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    if !matches(family) {
        return None;
    }
    Some(vec![(
        if family == MenuFamily::WireGuardPeer {
            "comment"
        } else {
            "name"
        },
        "audit-batch-template-changed".into(),
    )])
}
/// Base checked operations precede traffic execution contracts.
pub(super) fn operations(family: MenuFamily) -> Option<Vec<&'static str>> {
    if !matches(family) {
        return None;
    }
    let mut operations = vec!["add", "print", "get", "set", "reset", "remove"];
    if family.supports_disabled() {
        operations.extend(["enable", "disable"]);
    }
    if family == MenuFamily::WireGuardPeer {
        operations.push("move");
    }
    if matches!(
        family,
        MenuFamily::TrafficPacketTemplate | MenuFamily::TrafficRawPacketTemplate | MenuFamily::TrafficGeneratorStream
    ) {
        operations.push("unset");
    }
    Some(operations)
}
