// SPDX-License-Identifier: MIT OR Apache-2.0

//! A selection rule must retain a valid action even when unset is advertised.

use super::Context;
use super::find;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;

/// The captured rejection preserves the two positively created rows and their complete configurations.
pub(super) async fn required_action(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    if owned.len() != 2
        || owned.iter().any(|id| find(&before, id).is_none())
        || find(&before, &owned[0])
            .and_then(|row| row.get("do-take"))
            .is_none_or(|value| value != "1")
    {
        return Err(context.mismatch("unset", "required selection action fixture is missing"));
    }
    match context
        .call(
            "unset",
            &[("numbers", owned[0].clone()), ("value-name", "do-take".into())],
        )
        .await
    {
        Err(error)
            if error.kind == CommandFailureKind::Trap
                && error.message.ends_with(": failure: invalid do where action") => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(context.mismatch("unset", "clearing the required selection action unexpectedly succeeded")),
    }
    let after = context.read().await?;
    if before != after {
        return Err(context.mismatch(
            "unset",
            "rejected selection unset changed a row or its independent peer",
        ));
    }
    let entry = context.entry("unset");
    entry.assertions += 4;
    entry.exercise = CommandExercise::CheckedRejection { assertions: 4 };
    Ok(())
}
