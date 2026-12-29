// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reorder owned rows and restore every original static row position.

use super::Context;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::MenuFamily;
use crate::schema_audit::ordering::move_plan;
use crate::schema_audit::ordering::moved_before;
use crate::schema_audit::ordering::preserved_ordering_rows;
use crate::schema_audit::ordering::restored_move;
use crate::schema_audit::ordering::row_precedes;

/// Restoration runs even when readback fails so cleanup does not inherit a reordered list.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let [first, second, ..] = owned else {
        return Err(context.mismatch("move", "move requires two owned rows"));
    };
    let before = context.read().await?;
    // VRFs prepend new rows before the built-in main row. Plan from actual
    // guest order rather than assuming that creation order is printed order.
    let (first, second) = if row_precedes(&before, first, second) {
        (first, second)
    } else {
        (second, first)
    };
    let plan = move_plan(context.family.menu(), &before, first, second)
        .ok_or_else(|| context.mismatch("move", "owned rows were not initially ordered"))?;
    // A v6 bridge handler can accept the CLI plural selector without moving a row.
    // Probe the item selector only after both full inventories prove the first attempt unchanged.
    let selectors: &[&str] = if context.family == MenuFamily::BridgePort && context.version.starts_with("6.") {
        &["numbers", ".id"]
    } else {
        &["numbers"]
    };
    for selector in selectors {
        let operands = |restore| {
            plan.attributes(restore)
                .into_iter()
                .filter_map(|(field, value)| {
                    value.map(|value| (if field == "numbers" { *selector } else { field }, value.to_owned()))
                })
                .collect::<Vec<_>>()
        };
        context.call("move", &operands(false)).await?;
        let moved = context.read().await;
        context.call("move", &operands(true)).await?;
        let restored = context.read().await?;
        let moved = moved?;
        if matches!(
            context.family,
            MenuFamily::IpsecPolicyOrdering | MenuFamily::BfdConfigurationOrdering
        ) && (!preserved_ordering_rows(&before, &moved) || !preserved_ordering_rows(&before, &restored))
        {
            return Err(context.mismatch("move", "moving an owned row changed the static configuration"));
        }
        if moved_before(context.family.menu(), &moved, second, first)
            && restored_move(context.family.menu(), &restored, &before, plan.moved, &plan.restoration)
        {
            context.mutation("move", 3, [*selector, "destination"]);
            return Ok(());
        }
        if moved != before || restored != before {
            return Err(context.mismatch("move", "owned row ordering did not change and restore"));
        }
    }
    Err(context.mismatch("move", "owned row ordering did not change with either tested selector"))
}
