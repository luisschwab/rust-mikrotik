// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inactive OSPF children and legacy network selectors on documentation prefixes.

use super::MenuFamily;

/// Routing children with independent parent ownership.
pub(in crate::schema_audit::menu_batch) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::OspfInterfaceTemplate
            | MenuFamily::OspfRange
            | MenuFamily::OspfStaticNeighbor
            | MenuFamily::LegacyOspfNetwork
            | MenuFamily::LegacyOspfNbmaNeighbor
            | MenuFamily::LegacyRipNetwork
    )
}

/// Unique dependency names avoid cross-family and peer-row interference.
pub(in crate::schema_audit::menu_batch) fn parent(family: MenuFamily, index: usize) -> String {
    format!(
        "audit-batch-{}-parent-{index}",
        family.menu().trim_start_matches('/').replace('/', "-")
    )
}

/// Each OSPF child uses its own disabled instance and private stub area.
pub(in crate::schema_audit::menu_batch) fn area(family: MenuFamily, index: usize) -> String {
    format!("{}-area", parent(family, index))
}

/// Required identities use documentation addresses and isolated virtual ports.
pub(super) fn attributes(family: MenuFamily, index: usize) -> Vec<(&'static str, String)> {
    let prefix = if index == 0 { "192.0.2.0/24" } else { "198.51.100.0/24" };
    match family {
        MenuFamily::OspfInterfaceTemplate => vec![
            ("area", area(family, index)),
            ("interfaces", "ether2".into()),
            ("passive", "yes".into()),
        ],
        MenuFamily::OspfRange => vec![("area", area(family, index)), ("prefix", prefix.into())],
        MenuFamily::OspfStaticNeighbor => vec![
            ("area", area(family, index)),
            ("address", format!("192.0.2.{}%ether2", 200 + index)),
        ],
        MenuFamily::LegacyOspfNetwork => vec![("area", area(family, index)), ("network", prefix.into())],
        MenuFamily::LegacyOspfNbmaNeighbor => vec![
            ("instance", parent(family, index)),
            ("address", format!("192.0.2.{}", 200 + index)),
        ],
        MenuFamily::LegacyRipNetwork => vec![("network", prefix.into())],
        _ => unreachable!("caller restricts OSPF child recipes"),
    }
}

/// Typed print assertions accompany every state change.
pub(in crate::schema_audit::menu_batch::family) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    let field = match family {
        MenuFamily::OspfInterfaceTemplate => ("cost", "2"),
        MenuFamily::OspfRange => ("advertise", "no"),
        MenuFamily::OspfStaticNeighbor | MenuFamily::LegacyOspfNbmaNeighbor => ("poll-interval", "3m"),
        MenuFamily::LegacyOspfNetwork | MenuFamily::LegacyRipNetwork => ("network", "203.0.113.0/24"),
        _ => return None,
    };
    Some(vec![(field.0, field.1.into()), ("disabled", "no".into())])
}

/// v6 grammars are obtained locally; no generic argument trap counts as absence.
pub(in crate::schema_audit::menu_batch) const fn serial_index(family: MenuFamily) -> Option<usize> {
    match family {
        MenuFamily::OspfRange => Some(0),
        MenuFamily::LegacyOspfNetwork => Some(1),
        MenuFamily::LegacyOspfNbmaNeighbor => Some(2),
        MenuFamily::LegacyRipNetwork => Some(3),
        _ => None,
    }
}
