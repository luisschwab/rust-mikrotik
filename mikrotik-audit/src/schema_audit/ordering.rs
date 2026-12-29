// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared native row ordering and reversible move postconditions.

use mikrotik_common::row::Row;

/// Compare static configuration independently of row order and successor metadata.
/// BFD reports `.nextid` changes when moving a rule, while policy rows change print order.
pub(super) fn preserved_ordering_rows(before: &[Row], after: &[Row]) -> bool {
    let normalized = |rows: &[Row]| {
        let mut rows = rows
            .iter()
            .filter(|row| !row.get("dynamic").is_some_and(|value| value == "true"))
            .cloned()
            .collect::<Vec<_>>();
        for row in &mut rows {
            row.remove(".nextid");
        }
        rows.sort_by(|first, second| first.get(".id").cmp(&second.get(".id")));
        rows
    };
    normalized(before) == normalized(after)
}

/// Where a moved row must return to restore its original list position.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum MoveDestination<'a> {
    /// Insert before the original successor.
    Before(&'a str),
    /// Append at the end of the menu.
    End,
}

/// A reversible move plan retains the original successor, including intervening rows.
pub(super) struct MovePlan<'a> {
    /// Row selected for the first move and restoration.
    pub(super) moved: &'a str,
    /// First move destination; omitting it appends the selected row.
    pub(super) destination: MoveDestination<'a>,
    /// Original position to restore before cleanup.
    pub(super) restoration: MoveDestination<'a>,
}

/// Earlier v7 routing rules can hang when a backwards move is restored to the end.
/// Prefer an explicit successor provided by the owned sentinel row. When no successor
/// exists, append the first row and restore its original successor instead.
pub(super) fn move_plan<'a>(menu: &str, rows: &'a [Row], first: &'a str, second: &'a str) -> Option<MovePlan<'a>> {
    let restoration = move_restore_destination(rows, first, second)?;
    if menu == "/routing/rule" && restoration == MoveDestination::End {
        let order = static_row_order(rows);
        let index = order.iter().position(|id| *id == first)?;
        Some(MovePlan {
            moved: first,
            destination: MoveDestination::End,
            restoration: MoveDestination::Before(order.get(index + 1)?),
        })
    } else {
        Some(MovePlan {
            moved: second,
            destination: MoveDestination::Before(first),
            restoration,
        })
    }
}

impl MovePlan<'_> {
    /// Exact API operands, preserving absence of the append destination.
    pub(super) fn attributes(&self, restore: bool) -> Vec<(&'static str, Option<&str>)> {
        let mut attributes = vec![("numbers", Some(self.moved))];
        if let MoveDestination::Before(id) = if restore { &self.restoration } else { &self.destination } {
            attributes.push(("destination", Some(*id)));
        }
        attributes
    }
}

/// Reject missing rows or a changed starting order before issuing a move.
pub(super) fn move_restore_destination<'a>(rows: &'a [Row], first: &str, second: &str) -> Option<MoveDestination<'a>> {
    let order = static_row_order(rows);
    let first_index = order.iter().position(|id| *id == first)?;
    let second_index = order.iter().position(|id| *id == second)?;
    if first_index >= second_index {
        return None;
    }
    Some(
        order
            .get(second_index + 1)
            .map_or(MoveDestination::End, |id| MoveDestination::Before(id)),
    )
}

/// Operational dynamic rows can appear or disappear independently of a rule move.
/// Compare all static IDs, including rows not owned by the fixture.
pub(super) fn static_row_order(rows: &[Row]) -> Vec<&str> {
    rows.iter()
        .filter(|row| !row.get("dynamic").is_some_and(|value| value == "true"))
        .filter_map(|row| row.get(".id").map(String::as_str))
        .collect()
}

/// Compare row order without assuming consecutive positions or stable IDs.
pub(super) fn row_precedes(rows: &[Row], before: &str, after: &str) -> bool {
    let before = rows
        .iter()
        .position(|row| row.get(".id").is_some_and(|id| id == before));
    let after = rows.iter().position(|row| row.get(".id").is_some_and(|id| id == after));
    matches!((before, after), (Some(before), Some(after)) if before < after)
}

/// IS-IS prints creation order and reports a moved row's successor separately.
/// Require the observed link rather than accepting an unchanged printed list.
pub(super) fn moved_before(menu: &str, rows: &[Row], moved: &str, destination: &str) -> bool {
    if successor_order(menu) {
        row_successor(rows, moved) == Some(destination)
    } else {
        row_precedes(rows, moved, destination)
    }
}

/// Confirm both restoration and preservation of all other static rows.
pub(super) fn restored_move(
    menu: &str,
    rows: &[Row],
    before: &[Row],
    moved: &str,
    destination: &MoveDestination<'_>,
) -> bool {
    if static_row_order(rows) != static_row_order(before) {
        return false;
    }
    if !successor_order(menu) {
        return true;
    }
    let expected = match destination {
        MoveDestination::Before(id) => *id,
        // Actual CHR API completion marks a restored last row with this ID.
        MoveDestination::End => "*FFFFFFFF",
    };
    row_successor(rows, moved) == Some(expected)
        && before
            .iter()
            .filter(|row| !row.get("dynamic").is_some_and(|value| value == "true"))
            .filter_map(|row| row.get(".id"))
            .filter(|id| id.as_str() != moved)
            .all(|id| row_successor(rows, id) == row_successor(before, id))
}

/// Read only the ordering metadata for the selected internal row ID.
fn row_successor<'a>(rows: &'a [Row], id: &str) -> Option<&'a str> {
    rows.iter()
        .find(|row| row.get(".id").is_some_and(|value| value == id))
        .and_then(|row| row.get(".nextid").map(String::as_str))
}

/// These menus preserve creation order and expose requested ordering through metadata.
fn successor_order(menu: &str) -> bool {
    matches!(
        menu,
        "/routing/isis/interface-template"
            | "/routing/filter/num-list"
            | "/routing/filter/community-list"
            | "/routing/filter/community-large-list"
            | "/routing/filter/community-ext-list"
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_bfd_moves_change_order_without_changing_interval_or_peer() {
        #[derive(serde::Deserialize)]
        struct Capture {
            before: Vec<Row>,
            moved: Vec<Row>,
            restored: Vec<Row>,
        }
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-bfd-configuration-ordering.json")).unwrap();
        assert_eq!(captures.len(), 2);
        for capture in captures {
            let menu = "/routing/bfd/configuration";
            let plan = move_plan(menu, &capture.before, "*1", "*2").unwrap();
            assert!(moved_before(menu, &capture.moved, "*2", "*1"));
            assert!(preserved_ordering_rows(&capture.before, &capture.moved));
            assert!(preserved_ordering_rows(&capture.before, &capture.restored));
            assert!(restored_move(
                menu,
                &capture.restored,
                &capture.before,
                plan.moved,
                &plan.restoration
            ));
            let mut changed = capture.moved.clone();
            changed[0].insert("min-rx".into(), "300ms".into());
            assert!(!preserved_ordering_rows(&capture.before, &changed));
            assert!(!restored_move(
                menu,
                &capture.moved,
                &capture.before,
                plan.moved,
                &plan.restoration
            ));
        }
    }

    #[test]
    fn native_policy_moves_preserve_the_default_row_and_restore_owned_order() {
        #[derive(serde::Deserialize)]
        struct Capture {
            router_os_version: String,
            before: Vec<Row>,
            moved: Vec<Row>,
            restored: Vec<Row>,
        }
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-ipsec-policy-ordering.json")).unwrap();
        assert_eq!(captures.len(), 3);
        for capture in captures {
            let menu = "/ip/ipsec/policy";
            let plan = move_plan(menu, &capture.before, "*1000000", "*1000001").unwrap();
            assert!(moved_before(menu, &capture.moved, "*1000001", "*1000000"));
            assert_eq!(capture.before[0], capture.moved[0], "{}", capture.router_os_version);
            assert_eq!(capture.before[1], capture.moved[2]);
            assert_eq!(capture.before[2], capture.moved[1]);
            assert_eq!(capture.before, capture.restored);
            assert!(preserved_ordering_rows(&capture.before, &capture.moved));
            let mut changed = capture.moved.clone();
            changed[1].insert("dst-address".into(), "198.19.99.0/24".into());
            assert!(!preserved_ordering_rows(&capture.before, &changed));
            assert!(!preserved_ordering_rows(&capture.before, &capture.moved[1..]));
            assert!(restored_move(
                menu,
                &capture.restored,
                &capture.before,
                plan.moved,
                &plan.restoration
            ));
            assert!(!moved_before(menu, &capture.before, "*1000001", "*1000000"));
            assert!(!restored_move(
                menu,
                &capture.moved,
                &capture.before,
                plan.moved,
                &plan.restoration
            ));
        }
    }

    #[test]
    fn native_community_moves_require_successor_metadata_and_restore_every_row() {
        #[derive(serde::Deserialize)]
        struct Capture {
            menu: String,
            before: Vec<Row>,
            moved: Vec<Row>,
            restored: Vec<Row>,
        }
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../tests/fixtures/chr-community-ordering-metadata.json"
        ))
        .unwrap();
        assert_eq!(captures.len(), 6);
        for capture in captures {
            let plan = move_plan(&capture.menu, &capture.before, "*1", "*2").unwrap();
            assert_eq!(static_row_order(&capture.before), static_row_order(&capture.moved));
            assert!(moved_before(&capture.menu, &capture.moved, "*2", "*1"));
            assert!(restored_move(
                &capture.menu,
                &capture.restored,
                &capture.before,
                plan.moved,
                &plan.restoration
            ));
            let mut ignored = capture.moved.clone();
            ignored[1].remove(".nextid");
            assert!(!moved_before(&capture.menu, &ignored, "*2", "*1"));
            let mut wrong_restoration = capture.restored.clone();
            wrong_restoration[1].insert(".nextid".into(), "*1".into());
            assert!(!restored_move(
                &capture.menu,
                &wrong_restoration,
                &capture.before,
                plan.moved,
                &plan.restoration
            ));
        }
    }
    use super::*;

    #[test]
    fn native_routing_sentinel_moves_restore_before_the_unchanged_third_row() {
        let states: Vec<Vec<Row>> = serde_json::from_str(include_str!(
            "../../tests/fixtures/chr-routing-rule-sentinel-moves.json"
        ))
        .unwrap();
        let index = states
            .iter()
            .position(|rows| rows.first().and_then(|row| row.get(".id")).is_some_and(|id| id == "*2"))
            .unwrap();
        let before = &states[index - 1];
        let plan = move_plan("/routing/rule", before, "*1", "*2").unwrap();
        assert_eq!(
            plan.attributes(false),
            vec![("numbers", Some("*2")), ("destination", Some("*1"))]
        );
        assert_eq!(
            plan.attributes(true),
            vec![("numbers", Some("*2")), ("destination", Some("*3"))]
        );
        assert!(moved_before("/routing/rule", &states[index], "*2", "*1"));
        assert!(restored_move(
            "/routing/rule",
            &states[index + 1],
            before,
            plan.moved,
            &plan.restoration
        ));
        assert_eq!(row_successor(&states[index + 1], "*2"), Some("*3"));
        assert_eq!(states[index + 1][2], before[2]);
        let mut lost = states[index + 1].clone();
        lost.pop();
        assert!(!restored_move(
            "/routing/rule",
            &lost,
            before,
            plan.moved,
            &plan.restoration
        ));
    }

    #[test]
    fn native_routing_rule_forward_moves_restore_original_order_and_successor() {
        let states: Vec<Vec<Row>> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-routing-rule-forward-moves.json")).unwrap();
        let moved_index = states
            .iter()
            .position(|rows| rows.first().and_then(|row| row.get(".id")).is_some_and(|id| id == "*2"))
            .unwrap();
        let before = &states[moved_index - 1];
        let plan = move_plan("/routing/rule", before, "*1", "*2").unwrap();
        assert_eq!(plan.attributes(false), vec![("numbers", Some("*1"))]);
        assert_eq!(
            plan.attributes(true),
            vec![("numbers", Some("*1")), ("destination", Some("*2"))]
        );
        assert!(moved_before("/routing/rule", &states[moved_index], "*2", "*1"));
        assert!(!restored_move(
            "/routing/rule",
            &states[moved_index],
            before,
            plan.moved,
            &plan.restoration
        ));
        assert!(restored_move(
            "/routing/rule",
            &states[moved_index + 1],
            before,
            plan.moved,
            &plan.restoration
        ));
        let mut extended = before.clone();
        extended.insert(1, Row::from([(".id".into(), "*9".into())]));
        let plan = move_plan("/routing/rule", &extended, "*1", "*2").unwrap();
        assert_eq!(plan.restoration, MoveDestination::Before("*9"));
        assert!(!restored_move(
            "/routing/rule",
            &states[moved_index + 1],
            &extended,
            plan.moved,
            &plan.restoration
        ));
        assert!(move_plan("/routing/rule", before, "*2", "*1").is_none());
    }

    #[test]
    fn native_numeric_list_moves_require_successor_change_and_restoration() {
        let states: Vec<Vec<Row>> =
            serde_json::from_str(include_str!("../../tests/fixtures/chr-num-list-moves.json")).unwrap();
        let menu = "/routing/filter/num-list";
        assert_eq!(states.len(), 3);
        let destination = move_restore_destination(&states[0], "*1", "*2").unwrap();
        assert_eq!(destination, MoveDestination::End);
        assert!(!moved_before(menu, &states[0], "*2", "*1"));
        assert!(moved_before(menu, &states[1], "*2", "*1"));
        assert!(!row_precedes(&states[1], "*2", "*1"));
        assert!(!restored_move(menu, &states[1], &states[0], "*2", &destination));
        assert!(restored_move(menu, &states[2], &states[0], "*2", &destination));
        let mut damaged = states[2].clone();
        damaged[0].insert(".nextid".into(), "*2".into());
        assert!(!restored_move(menu, &damaged, &states[0], "*2", &destination));
    }
}
