// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned static MPLS neighbor and binding factories.

use super::MenuFamily;

/// Static MPLS resource families handled by this factory.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::MplsLdpNeighbor
            | MenuFamily::MplsLocalMapping
            | MenuFamily::MplsRemoteMapping
            | MenuFamily::LegacyMplsLocalBinding
            | MenuFamily::LegacyMplsRemoteBinding
    )
}

/// Use distinct prefixes, ownership comments, and labels outside the legacy dynamic range.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::MplsLdpNeighbor => vec![
            ("comment", name),
            ("transport", format!("192.0.2.{}", 200 + index)),
            ("send-targeted", "no".into()),
        ],
        MenuFamily::MplsLocalMapping
        | MenuFamily::MplsRemoteMapping
        | MenuFamily::LegacyMplsLocalBinding
        | MenuFamily::LegacyMplsRemoteBinding => {
            let mut attributes = vec![
                ("comment", name),
                (
                    "dst-address",
                    if index == 0 { "192.0.2.0/24" } else { "198.51.100.0/24" }.into(),
                ),
                (
                    "label",
                    if family == MenuFamily::LegacyMplsLocalBinding {
                        if index == 0 { "none" } else { "alert" }.into()
                    } else {
                        (1000 + index).to_string()
                    },
                ),
            ];
            if matches!(family, MenuFamily::MplsLocalMapping | MenuFamily::MplsRemoteMapping) {
                attributes.push(("vrf", "main".into()));
            }
            if matches!(
                family,
                MenuFamily::MplsRemoteMapping | MenuFamily::LegacyMplsRemoteBinding
            ) {
                attributes.push(("nexthop", "192.0.2.200".into()));
            }
            attributes
        }
        _ => unreachable!("parent dispatch selects only static MPLS resources"),
    }
}

/// Bind only isolated ether2 and its disabled ether1 peer, with explicit MTU or hello interval.
pub(super) fn interface_attributes(family: MenuFamily, index: usize) -> Vec<(&'static str, String)> {
    vec![
        ("interface", if index == 0 { "ether2" } else { "ether1" }.into()),
        (
            if family == MenuFamily::MplsInterface {
                "mpls-mtu"
            } else {
                "hello-interval"
            },
            if family == MenuFamily::MplsInterface {
                "1500"
            } else {
                "5s"
            }
            .into(),
        ),
    ]
}
