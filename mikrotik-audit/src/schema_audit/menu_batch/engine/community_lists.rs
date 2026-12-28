// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check both community expression modes and their replacement semantics.

use super::Context;
use super::find;
use super::matches_fields;
use super::operations::change;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::family::software::community_lists;

/// A regexp replaces communities, and restoring communities removes the regexp.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    if !community_lists::matches(context.family) {
        return Ok(());
    }
    let id = &owned[0];
    change(context, id, &[("regexp", "64512.*".into())]).await?;
    let regex_rows = context.read().await?;
    let regex = find(&regex_rows, id).ok_or_else(|| context.mismatch("set", "owned regexp row disappeared"))?;
    if regex.get("communities").is_some_and(|value| !value.is_empty()) {
        return Err(context.mismatch("set", "regexp did not replace the community expression"));
    }
    let restored = context
        .attributes(0)
        .into_iter()
        .find(|(field, _)| *field == "communities")
        .ok_or_else(|| context.mismatch("set", "owned community fixture has no expression"))?;
    change(context, id, &[restored]).await?;
    let rows = context.read().await?;
    let expression = find(&rows, id).ok_or_else(|| context.mismatch("set", "owned community row disappeared"))?;
    if expression.get("regexp").is_some_and(|value| !value.is_empty())
        || !matches_fields(context.family, &rows, &owned[1], &context.attributes(1))
    {
        return Err(context.mismatch("set", "community restoration retained regexp or changed the peer row"));
    }
    context.mutation("set", 3, ["numbers", "communities", "regexp"]);
    Ok(())
}
