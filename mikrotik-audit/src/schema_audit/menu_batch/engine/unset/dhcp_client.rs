// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy DHCP option clearing is checked against a nonempty list and an independent disabled client.

use mikrotik_common::row::Row;

use super::super::Context;
use super::super::find;
use super::super::operations::change;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::menu_batch::resource_grammar::SerialUnsetGrammar;

/// Preserve only the owned static clients; unrelated management lease timers remain live.
fn owned_rows(context: &Context<'_>, rows: &[Row], owned: &[String]) -> Result<Vec<Row>, CommandFailure> {
    owned
        .iter()
        .map(|id| {
            find(rows, id)
                .cloned()
                .ok_or_else(|| context.mismatch("unset", "owned DHCP client disappeared"))
        })
        .collect()
}

/// Check two ignored clears against a nonempty list, then explicitly restore the empty list.
pub(super) async fn exercise(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    const FIELD: &str = "dhcp-options";
    if context.metadata.serial_dhcp_client != SerialUnsetGrammar::Property(FIELD) {
        return Err(context.mismatch("unset", "DHCP option clearing grammar was not positively observed"));
    }
    let rows = context.read().await?;
    let before = owned_rows(context, &rows, owned)?;
    if before.len() != 2
        || before.iter().any(|row| {
            row.get(FIELD).is_some_and(|value| !value.is_empty())
                || row.get("disabled").map(String::as_str) != Some("true")
        })
    {
        return Err(context.mismatch("unset", "DHCP clients are not disabled with empty option lists"));
    }
    let id = &owned[0];
    let getter = [("number", id.clone()), ("value-name", FIELD.into())];
    let initial = context.call("get", &getter).await?;
    if !initial.rows.is_empty() || !initial.completion.is_empty() {
        return Err(context.mismatch("get", "empty DHCP options differ from the captured empty reply"));
    }
    change(context, id, &[(FIELD, "hostname".into())]).await?;
    let rows = context.read().await?;
    let configured = owned_rows(context, &rows, owned)?;
    let mut expected = before.clone();
    expected[0].insert(FIELD.into(), "hostname".into());
    if configured != expected {
        return Err(context.mismatch(
            "set",
            "DHCP option change affected its independent client or other fields",
        ));
    }
    let value = context.call("get", &getter).await?;
    if !value.rows.is_empty() || value.completion.get("ret").is_none_or(String::is_empty) {
        return Err(context.mismatch("get", "configured DHCP options lack a nonempty scalar witness"));
    }
    for _ in 0..2 {
        let reply = context
            .call("unset", &[("numbers", id.clone()), ("value-name", FIELD.into())])
            .await?;
        let rows = context.read().await?;
        let after = context.call("get", &getter).await?;
        if !reply.rows.is_empty()
            || !reply.completion.is_empty()
            || owned_rows(context, &rows, owned)? != configured
            || after.rows != value.rows
            || after.completion != value.completion
        {
            return Err(context.mismatch("unset", "legacy DHCP option unset differed from captured invariance"));
        }
    }
    context
        .call("set", &[("numbers", id.clone()), (FIELD, String::new())])
        .await?;
    let rows = context.read().await?;
    let restored = context.call("get", &getter).await?;
    if owned_rows(context, &rows, owned)? != before || !restored.rows.is_empty() || !restored.completion.is_empty() {
        return Err(context.mismatch("set", "empty DHCP options and independent client were not restored"));
    }
    context.mutation("set", 3, ["numbers", FIELD]);
    let get = context.entry("get");
    get.returned_properties.insert(FIELD.into());
    get.assertions += 3;
    get.exercise = CommandExercise::Read { rows: 1 };
    let unset = context.entry("unset");
    unset.assertions += 8;
    unset.exercise = CommandExercise::CheckedNoOp {
        assertions: unset.assertions,
    };
    Ok(())
}
