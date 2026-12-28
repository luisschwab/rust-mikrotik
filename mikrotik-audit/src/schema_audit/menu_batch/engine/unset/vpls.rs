// SPDX-License-Identifier: MIT OR Apache-2.0

//! Legacy VPLS cannot clear its only advertised, required tunnel identifier.

use super::Context;
use super::find;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::menu_batch::resource_grammar::SerialUnsetGrammar;

/// Exact native grammar and rejection must preserve both positively created rows.
pub(super) async fn required_id(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    if context.metadata.serial_vpls != SerialUnsetGrammar::Property("vpls-id") {
        return Err(context.mismatch("unset", "legacy VPLS single required-ID grammar was not observed"));
    }
    let before = context.read().await?;
    if owned.len() != 2 || owned.iter().any(|id| find(&before, id).is_none()) {
        return Err(context.mismatch("unset", "legacy VPLS owned rows are missing"));
    }
    for _ in 0..2 {
        match context
            .call(
                "unset",
                &[("numbers", owned[0].clone()), ("value-name", "vpls-id".into())],
            )
            .await
        {
            Err(error) if required_id_rejection(&error) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(context.mismatch("unset", "required VPLS ID unexpectedly cleared")),
        }
        if before != context.read().await? {
            return Err(context.mismatch("unset", "rejected VPLS clearing changed a row or its independent peer"));
        }
    }
    let entry = context.entry("unset");
    entry.assertions += 6;
    entry.exercise = CommandExercise::CheckedRejection {
        assertions: entry.assertions,
    };
    Ok(())
}

/// Do not accept a different command, a missing item, or an unrelated trap as this contract.
fn required_id_rejection(error: &CommandFailure) -> bool {
    error.command == "/interface/vpls/unset"
        && error.kind == CommandFailureKind::Trap
        && error.message == "RouterOS trap while running /interface/vpls/unset: failure: must set vpls-id"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_captured_required_id_trap_is_accepted() {
        let native = CommandFailure {
            command: "/interface/vpls/unset".into(),
            kind: CommandFailureKind::Trap,
            message: "RouterOS trap while running /interface/vpls/unset: failure: must set vpls-id".into(),
        };
        assert!(required_id_rejection(&native));
        let mut other = native.clone();
        other.command = "/interface/vpls/set".into();
        assert!(!required_id_rejection(&other));
        other = native.clone();
        other.kind = CommandFailureKind::Unsupported;
        assert!(!required_id_rejection(&other));
        other = native;
        other.message = "RouterOS trap while running /interface/vpls/unset: no such item".into();
        assert!(!required_id_rejection(&other));
    }
}
