// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy lease placement accepts unset while retaining its nondefault queue reference.

use super::super::Context;
use super::super::find;
use super::super::operations::change;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::resource_grammar::SerialUnsetGrammar;

/// Establish a visible nondefault value, then check two ignored clears and restoration.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    const FIELD: &str = "insert-queue-before";
    const QUEUE: &str = "audit-batch-dhcp-lease-queue";
    if context.metadata.serial_dhcp_lease != SerialUnsetGrammar::Property(FIELD) {
        return Err(context.mismatch("unset", "legacy lease placement grammar was not positively observed"));
    }
    let before = context.read().await?;
    let id = &owned[0];
    let original = find(&before, id)
        .and_then(|row| row.get(FIELD))
        .cloned()
        .ok_or_else(|| context.mismatch("unset", "legacy queue placement is not visible without its rate policy"))?;
    if original == QUEUE {
        return Err(context.mismatch("unset", "legacy queue placement was already nondefault"));
    }
    let scalar = [("number", id.clone()), ("value-name", FIELD.into())];
    let initial = context.call("get", &scalar).await?;
    change(context, id, &[(FIELD, QUEUE.into())]).await?;
    let configured = context.read().await?;
    let value = context.call("get", &scalar).await?;
    if !value.rows.is_empty()
        || value.completion.get("ret").is_none_or(String::is_empty)
        || value.completion == initial.completion
    {
        return Err(context.mismatch(
            "get",
            "legacy queue placement getter did not witness the nondefault reference",
        ));
    }
    let mut expected = before.clone();
    let first = expected
        .iter_mut()
        .find(|row| row.get(".id") == Some(id))
        .ok_or_else(|| context.mismatch("unset", "owned lease disappeared"))?;
    first.insert(FIELD.into(), QUEUE.into());
    if configured != expected {
        return Err(context.mismatch("set", "queue placement changed its independent lease or other fields"));
    }
    for _ in 0..2 {
        let reply = context
            .call("unset", &[("numbers", id.clone()), ("value-name", FIELD.into())])
            .await?;
        if !reply.rows.is_empty() || !reply.completion.is_empty() || context.read().await? != configured {
            return Err(context.mismatch(
                "unset",
                "legacy unset differed from captured complete inventory invariance",
            ));
        }
        let after = context.call("get", &scalar).await?;
        if after.rows != value.rows || after.completion != value.completion {
            return Err(context.mismatch("get", "ignored unset changed its nondefault scalar reference"));
        }
    }
    change(context, id, &[(FIELD, original)]).await?;
    if context.read().await? != before {
        return Err(context.mismatch("set", "legacy lease placement was not restored"));
    }
    let getter = context.entry("get");
    getter.returned_properties.insert(FIELD.into());
    getter.verified_properties.insert(FIELD.into());
    getter.assertions += 3;
    getter.exercise = CommandExercise::Read { rows: 1 };
    let entry = context.entry("unset");
    entry.assertions += 6;
    entry.exercise = CommandExercise::CheckedNoOp {
        assertions: entry.assertions,
    };
    Ok(())
}
