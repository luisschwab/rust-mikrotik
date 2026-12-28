// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disabled QKD contracts preserve the complete configuration and never retrieve keys.

use std::collections::BTreeSet;

use mikrotik_common::row::Row;

use super::Context;
use super::probe_absent_menu;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;

/// Nondefault software settings; the endpoint stays disabled throughout the contract.
const SETTINGS: [(&str, &str); 5] = [
    ("address", "127.0.0.1:8443"),
    ("kme-id", "audit-owned-kme"),
    ("peer-sae-id", "audit-owned-peer-sae"),
    ("cache-size", "4"),
    ("key-size", "256"),
];

/// Require a fresh singleton and restore it even when a dependent request fails.
pub(super) async fn exercise(context: &mut Context<'_>, operations: &BTreeSet<String>) {
    let before = match singleton(context).await {
        Ok(row) => row,
        Err(error) => {
            let absent = error.kind == CommandFailureKind::Unsupported;
            context.failed(error);
            if absent {
                probe_absent_menu(context, operations).await;
            }
            return;
        }
    };
    if before.get("enabled").map(String::as_str) != Some("false") {
        context.failed(context.mismatch("set", "QKD fixture requires a positively observed disabled singleton"));
        return;
    }
    if let Err(error) = configure_and_probe(context, operations, &before).await {
        context.failed(error);
    }
    if let Err(error) = restore(context, &before).await {
        context.failed(error);
    }
}

/// Typed print must contain one row; absence is never replaced with defaults.
async fn singleton(context: &mut Context<'_>) -> Result<Row, CommandFailure> {
    let mut rows = context.read().await?;
    if rows.len() != 1 {
        return Err(context.mismatch("print", "QKD did not return exactly one typed singleton"));
    }
    Ok(rows.remove(0))
}

/// Check each nondefault setting, its scalar getter, and independent field invariance.
async fn configure_and_probe(
    context: &mut Context<'_>,
    operations: &BTreeSet<String>,
    before: &Row,
) -> Result<(), CommandFailure> {
    let mut expected = before.clone();
    for (field, value) in SETTINGS {
        if expected.get(field).map(String::as_str) == Some(value) {
            return Err(context.mismatch("set", "QKD configuration is not a fresh default fixture"));
        }
        context.call("set", &[(field, value.into())]).await?;
        expected.insert(field.into(), value.into());
        if singleton(context).await? != expected {
            return Err(context.mismatch("set", "QKD setting readback or independent configuration changed"));
        }
        context.mutation("set", 2, [field]);
        if operations.contains("get") {
            let response = context.call("get", &[("value-name", field.into())]).await?;
            if !response.rows.is_empty() || response.completion.get("ret").map(String::as_str) != Some(value) {
                return Err(context.mismatch("get", "QKD scalar differs from its configured typed print value"));
            }
            let entry = context.entry("get");
            entry.returned_properties.insert(field.into());
            entry.verified_properties.insert(field.into());
            entry.assertions += 1;
            entry.exercise = CommandExercise::Read { rows: 1 };
        }
    }
    for (operation, arguments) in requests() {
        if operations.contains(operation) {
            rejected_request(context, operation, &arguments, &expected).await?;
        }
    }
    Ok(())
}

/// Supply complete native operands rather than relying on missing-argument traps.
fn requests() -> [(&'static str, Vec<(&'static str, String)>); 4] {
    [
        ("get-status", Vec::new()),
        ("get-key-cached", Vec::new()),
        ("get-key", vec![("number", "1".into())]),
        (
            "get-key-with-ids",
            vec![("key-ids", "00000000-0000-4000-8000-000000000001".into())],
        ),
    ]
}

/// This exact state error is a checked rejection, never successful key retrieval.
fn disabled(error: &CommandFailure) -> bool {
    error.kind == CommandFailureKind::Trap && error.message.ends_with(": failure: QKD is disabled")
}

/// Repeated valid requests must reject without changing any configured or runtime field.
async fn rejected_request(
    context: &mut Context<'_>,
    operation: &str,
    arguments: &[(&str, String)],
    expected: &Row,
) -> Result<(), CommandFailure> {
    for _ in 0..2 {
        let result = context.call(operation, arguments).await;
        match result {
            Err(error) if disabled(&error) => {}
            Err(error) => return Err(error),
            Ok(_) => return Err(context.mismatch(operation, "disabled QKD request unexpectedly succeeded")),
        }
        if singleton(context).await? != *expected {
            return Err(context.mismatch(operation, "rejected QKD request changed configuration or key counters"));
        }
    }
    let entry = context.entry(operation);
    entry.assertions += 4;
    entry.exercise = CommandExercise::CheckedRejection {
        assertions: entry.assertions,
    };
    Ok(())
}

/// Reset must restore all fields, including the certificate sentinel and key counters.
async fn restore(context: &mut Context<'_>, before: &Row) -> Result<(), CommandFailure> {
    let changed = singleton(context).await? != *before;
    context.call("reset", &[]).await?;
    if singleton(context).await? != *before {
        return Err(context.mismatch("reset", "QKD reset did not restore the complete original singleton"));
    }
    if changed {
        context.mutation("reset", 2, core::iter::empty::<&str>());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_contract_does_not_accept_operand_transport_or_other_service_errors() {
        let command = "/ip/ipsec/key/qkd/get-key".to_owned();
        let mut error = CommandFailure {
            command,
            kind: CommandFailureKind::Trap,
            message: "RouterOS trap while running /ip/ipsec/key/qkd/get-key: failure: QKD is disabled".into(),
        };
        assert!(disabled(&error));
        for message in [
            "failure: QKD is disabled",
            "failure: missing key-ids",
            "failure: connection refused",
        ] {
            error.message = message.into();
            assert!(!disabled(&error));
        }
        error.message = "RouterOS trap: failure: QKD is disabled".into();
        error.kind = CommandFailureKind::Unsupported;
        assert!(!disabled(&error));
        error.kind = CommandFailureKind::Timeout;
        assert!(!disabled(&error));
    }
}
