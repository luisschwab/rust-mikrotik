// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent routing identities and inactive documentation-address candidates.

use super::MenuFamily;

/// Recipes with no externally reachable peers or active forwarding interfaces.
pub(super) const fn matches(family: MenuFamily) -> bool {
    matches!(
        family,
        MenuFamily::RipInstance
            | MenuFamily::PimInstance
            | MenuFamily::RipInterfaceTemplate
            | MenuFamily::PimInterfaceTemplate
            | MenuFamily::PimStaticRp
            | MenuFamily::Rpki
            | MenuFamily::RipStaticNeighbor
            | MenuFamily::PimBsrCandidate
            | MenuFamily::PimRpCandidate
            | MenuFamily::OspfInstance
            | MenuFamily::OspfArea
    )
}

/// OSPF areas refer only to their own disabled instance dependency.
pub(super) fn attributes(family: MenuFamily, name: String, index: usize) -> Vec<(&'static str, String)> {
    match family {
        MenuFamily::RipStaticNeighbor => {
            vec![
                ("address", format!("192.0.2.{}", 200 + index)),
                ("instance", parent(family).into()),
            ]
        }
        MenuFamily::PimBsrCandidate | MenuFamily::PimRpCandidate => vec![
            ("address", format!("192.0.2.{}%ether2", 200 + index)),
            ("instance", parent(family).into()),
        ],
        MenuFamily::OspfInstance | MenuFamily::RipInstance | MenuFamily::PimInstance => vec![("name", name)],
        MenuFamily::RipInterfaceTemplate | MenuFamily::PimInterfaceTemplate => vec![
            ("instance", format!("{}{index}", parent(family))),
            ("interfaces", "ether2".into()),
        ],
        MenuFamily::PimStaticRp => vec![
            ("instance", parent(family).into()),
            ("address", format!("192.0.2.{}", 200 + index)),
            ("group", "239.0.0.0/8".into()),
        ],
        MenuFamily::Rpki => vec![
            ("address", "127.0.0.1".into()),
            ("port", (3323 + index).to_string()),
            ("group", name),
        ],
        MenuFamily::OspfArea => vec![
            ("name", name),
            ("instance", "audit-batch-ospf-area-instance".into()),
            ("area-id", format!("0.0.0.{}", 40 + index)),
            ("type", "stub".into()),
        ],
        _ => unreachable!("caller restricts routing recipe families"),
    }
}

/// Dependency markers are unique per family so concurrent contracts cannot share parents.
pub(in crate::schema_audit::menu_batch) const fn parent(family: MenuFamily) -> &'static str {
    match family {
        MenuFamily::RipInterfaceTemplate => "audit-batch-rip-template-instance-",
        MenuFamily::PimInterfaceTemplate => "audit-batch-pim-template-instance-",
        MenuFamily::PimStaticRp => "audit-batch-pim-static-rp-instance",
        MenuFamily::RipStaticNeighbor => "audit-batch-rip-static-instance",
        MenuFamily::PimBsrCandidate => "audit-batch-pim-bsr-instance",
        MenuFamily::PimRpCandidate => "audit-batch-pim-rp-instance",
        _ => panic!("only dependent routing candidates request a parent"),
    }
}

/// Explicit state changes shared by the routing menu execution engine.
pub(in crate::schema_audit::menu_batch::family) fn changes(family: MenuFamily) -> Option<Vec<(&'static str, String)>> {
    match family {
        MenuFamily::PimBsrCandidate | MenuFamily::PimRpCandidate => Some(vec![
            ("address", "192.0.2.210%ether2".into()),
            ("disabled", "no".into()),
        ]),
        MenuFamily::RipStaticNeighbor => Some(vec![("address", "192.0.2.210".into()), ("disabled", "no".into())]),
        MenuFamily::RipInstance | MenuFamily::PimInstance => Some(vec![("disabled", "no".into())]),
        MenuFamily::RipInterfaceTemplate => Some(vec![("cost", "2".into()), ("disabled", "no".into())]),
        MenuFamily::PimInterfaceTemplate => Some(vec![("priority", "2".into()), ("disabled", "no".into())]),
        MenuFamily::PimStaticRp => Some(vec![("group", "239.1.0.0/16".into()), ("disabled", "no".into())]),
        MenuFamily::Rpki => Some(vec![("port", "3333".into()), ("disabled", "no".into())]),
        MenuFamily::OspfInstance | MenuFamily::OspfArea => Some(vec![
            ("comment", "audit-batch-routing-changed".into()),
            ("disabled", "no".into()),
        ]),
        _ => None,
    }
}
