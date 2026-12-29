// SPDX-License-Identifier: MIT OR Apache-2.0

//! Captured mode-config toggles accept requests without exposing a disabled state.

use super::Context;
use super::find;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;

/// Prove the observed no-op with positive getters, exact property rejections,
/// and unchanged complete collections. Ignored operands receive no argument credit.
pub(super) async fn exercise(
    context: &mut Context<'_>,
    operation: &str,
    owned: &[String],
) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let id = &owned[0];
    let name = find(&before, id)
        .and_then(|row| row.get("name"))
        .cloned()
        .ok_or_else(|| context.mismatch(operation, "owned mode configuration has no name"))?;
    for id in owned {
        let row = find(&before, id).ok_or_else(|| context.mismatch(operation, "owned mode configuration is absent"))?;
        if row.contains_key("disabled") {
            return Err(context.mismatch(operation, "mode configuration now exposes a disabled state"));
        }
    }
    name_control(context, operation, id, &name).await?;
    disabled_rejection(context, operation, id).await?;
    let reply = context.call(operation, &[("numbers", id.clone())]).await?;
    if !reply.rows.is_empty() || !reply.completion.is_empty() {
        return Err(context.mismatch(operation, "mode configuration toggle returned an unexpected value"));
    }
    let after = context.read().await?;
    if after != before {
        return Err(context.mismatch(operation, "toggle changed an owned configuration or an independent row"));
    }
    name_control(context, operation, id, &name).await?;
    disabled_rejection(context, operation, id).await?;
    let entry = context.entry(operation);
    entry.assertions += 6 + owned.len();
    entry.exercise = CommandExercise::CheckedNoOp {
        assertions: entry.assertions,
    };
    Ok(())
}

/// A positive scalar control distinguishes inaccessible rows from unsupported properties.
async fn name_control(context: &mut Context<'_>, operation: &str, id: &str, name: &str) -> Result<(), CommandFailure> {
    let result = context
        .call("get", &[("number", id.into()), ("value-name", "name".into())])
        .await?;
    if result.completion.get("ret").map(String::as_str) != Some(name) {
        return Err(context.mismatch(operation, "mode configuration name getter failed its positive control"));
    }
    Ok(())
}

/// Both native major versions reject this exact getter property instead of returning a flag.
async fn disabled_rejection(context: &mut Context<'_>, operation: &str, id: &str) -> Result<(), CommandFailure> {
    match context
        .call("get", &[("number", id.into()), ("value-name", "disabled".into())])
        .await
    {
        Err(failure)
            if failure.kind == CommandFailureKind::Trap
                && failure.message.contains("input does not match any value of value-name") =>
        {
            Ok(())
        }
        _ => Err(context.mismatch(
            operation,
            "mode configuration disabled getter changed its native rejection",
        )),
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        command: String,
        rows: Vec<Row>,
        completion: Row,
        traps: Vec<Row>,
    }

    #[test]
    fn native_mode_config_toggles_preserve_rows_and_reject_disabled_getters() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/chr-mode-config-toggle-noops.json"
        ))
        .unwrap();
        for version in ["7.24.5", "6.49.22"] {
            let local: Vec<_> = captures
                .iter()
                .filter(|capture| capture.router_os_version == version)
                .collect();
            let prints: Vec<_> = local
                .iter()
                .filter(|capture| capture.command.ends_with("/print"))
                .collect();
            assert_eq!(prints.len(), 3);
            assert!(prints.iter().all(|capture| capture.rows == prints[0].rows));
            assert!(
                prints
                    .iter()
                    .all(|capture| capture.rows.iter().all(|row| !row.contains_key("disabled")))
            );
            let getters: Vec<_> = local
                .iter()
                .filter(|capture| capture.command.ends_with("/get"))
                .collect();
            assert_eq!(getters.len(), 3);
            assert!(getters.iter().all(|capture| capture.traps.iter().any(|trap| {
                trap.get("message")
                    .is_some_and(|message| message == "input does not match any value of value-name")
            })));
            let toggles: Vec<_> = local
                .iter()
                .filter(|capture| capture.command.ends_with("/enable") || capture.command.ends_with("/disable"))
                .collect();
            assert_eq!(toggles.len(), 2);
            assert!(
                toggles.iter().all(|capture| capture.rows.is_empty()
                    && capture.completion.is_empty()
                    && capture.traps.is_empty())
            );
        }
    }
}
