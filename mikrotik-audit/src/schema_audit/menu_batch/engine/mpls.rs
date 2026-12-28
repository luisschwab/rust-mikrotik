// SPDX-License-Identifier: MIT OR Apache-2.0

//! Named label selectors and actual configuration API bounds on owned disabled mappings.

use super::Context;
use super::find;
use super::operations::change;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::menu_batch::MenuFamily;

/// Exercise label alternatives before restoring a valid enabled configuration.
pub(super) async fn labels(context: &mut Context<'_>, owned: &[String]) -> Result<(), CommandFailure> {
    if !matches!(
        context.family,
        MenuFamily::MplsLocalMapping
            | MenuFamily::MplsRemoteMapping
            | MenuFamily::LegacyMplsLocalBinding
            | MenuFamily::LegacyMplsRemoteBinding
    ) {
        return Ok(());
    }
    let id = &owned[0];
    change(context, id, &[("disabled", "yes".into())]).await?;
    if context.family == MenuFamily::LegacyMplsLocalBinding {
        // Legacy local bindings require unique labels even while disabled.
        // Reserve `none` for the peer while cycling the first owned mapping.
        change(context, &owned[1], &[("label", "none".into())]).await?;
    }
    // The API accepts 1048576, although it is outside the packet label's bit
    // width. Keep the fixture disabled until the normal label is restored.
    for value in ["alert", "expl-null", "expl-null6", "impl-null", "1048576"] {
        change(context, id, &[("label", value.into())]).await?;
    }
    let before = context.read().await?;
    let command = format!("{}/set", context.family.menu());
    match context
        .call("set", &[("numbers", id.clone()), ("label", "1048577".into())])
        .await
    {
        Err(error) if overflow_trap(&error, &command, context.version) => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(context.mismatch("set", "label above the captured API bound was accepted")),
    }
    let after = context.read().await?;
    for id in owned {
        if find(&before, id)
            .zip(find(&after, id))
            .is_none_or(|(before, after)| before != after)
        {
            return Err(context.mismatch("set", "rejected label changed an owned mapping or its independent peer"));
        }
    }
    context.mutation("set", 1 + owned.len(), ["numbers", "label"]);
    change(context, id, &context.family.changes()).await?;
    if context.family == MenuFamily::LegacyMplsLocalBinding {
        change(context, &owned[1], &[("label", "alert".into())]).await?;
    }
    Ok(())
}

/// Exact endpoint, operand domain, and version-local numeric bounds are required.
fn overflow_trap(error: &CommandFailure, command: &str, version: &str) -> bool {
    let lower = if version.starts_with("6.") { "0" } else { "16" };
    error.kind == CommandFailureKind::Trap
        && error.command == command
        && error.message.contains("invalid value for argument label:")
        && error
            .message
            .ends_with(&format!("value of label-num out of range ({lower}..1048576)"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numeric_rejection_requires_the_actual_field_endpoint_and_bounds() {
        let command = "/mpls/ldp/local-mapping/set";
        let mut error = CommandFailure { command: command.into(), kind: CommandFailureKind::Trap, message: "invalid value for argument label:\r\n    input does not match any value of label-enum\r\n    value of label-num out of range (16..1048576)".into() };
        assert!(overflow_trap(&error, command, "7.24.5"));
        assert!(!overflow_trap(&error, command, "6.49.22"));
        assert!(!overflow_trap(&error, "/mpls/ldp/remote-mapping/set", "7.24.5"));
        error.kind = CommandFailureKind::Transport;
        assert!(!overflow_trap(&error, command, "7.24.5"));
        error.kind = CommandFailureKind::Trap;
        error.message = "invalid value for argument label: label from dynamic range".into();
        assert!(!overflow_trap(&error, command, "7.24.5"));
    }
}
