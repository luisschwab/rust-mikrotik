// SPDX-License-Identifier: MIT OR Apache-2.0

//! Root variable requests without a continuation leave persistent variables unchanged.

use std::collections::BTreeSet;

use mikrotik_types::primitives::RouterOsDuration;

use super::CALL_TIMEOUT;
use super::Context;
use super::find;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::menu_batch::family::ROOT_CONTROL_PATHS;

/// Use a positively created target and peer; an empty table cannot witness ignored assignment.
pub(super) async fn exercise(
    context: &mut Context<'_>,
    owned: &[String],
    operations: &BTreeSet<String>,
) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    let name = owned
        .first()
        .and_then(|id| find(&before, id))
        .and_then(|row| row.get("name"))
        .ok_or_else(|| mismatch("/global", "owned scripting target is absent"))?;
    for path in ["/global", "/local", "/set"] {
        if !operations.contains(path) {
            continue;
        }
        for marker in ["audit-root-first", "audit-root-second"] {
            let result = context
                .call_path(path, &[("name", name.clone()), ("value", marker.into())])
                .await?;
            if !result.rows.is_empty() || !result.completion.is_empty() {
                return Err(mismatch(path, "root variable request returned an unexpected response"));
            }
            let after = context.read().await?;
            if after != before || owned.iter().any(|id| find(&after, id).is_none()) {
                return Err(mismatch(
                    path,
                    "root request changed persistent variables or their independent peer",
                ));
            }
        }
        let entry = context
            .commands
            .entry(path.into())
            .or_insert_with(|| empty_coverage(path.into(), CommandOrigin::Fixture));
        entry.assertions += 6;
        entry.exercise = CommandExercise::CheckedNoOp { assertions: 6 };
        // Values were not persistently assigned; never credit them as verified mutation arguments.
    }
    for path in ROOT_CONTROL_PATHS {
        if operations.contains(*path)
            && let Err(error) = empty_control(context, owned, path).await
        {
            context.failed(error);
        }
    }
    Ok(())
}

/// No-continuation controls cannot earn argument or statement-body credit. Both
/// owned variables and the full environment must survive each finite request.
async fn empty_control(context: &mut Context<'_>, owned: &[String], path: &str) -> Result<(), CommandFailure> {
    let before = context.read().await?;
    if owned.iter().any(|id| find(&before, id).is_none()) {
        return Err(mismatch(
            path,
            "root control lacks its positively created target and peer",
        ));
    }
    let mut outcome = None;
    for _ in 0..2 {
        let current = match context.call_path(path, &[]).await {
            Err(error) if is_scope_rejection(path, &error) => RootOutcome::ScopeRejection,
            Err(error) => return Err(error),
            Ok(reply) => {
                if path == "/time" && reply.rows.is_empty() && reply.completion.len() == 1 {
                    let duration = reply
                        .completion
                        .get("ret")
                        .and_then(|value| value.parse::<RouterOsDuration>().ok());
                    if !matches!(duration, Some(RouterOsDuration::Finite(value)) if value <= CALL_TIMEOUT) {
                        return Err(mismatch(path, "timer returned no finite bounded duration"));
                    }
                    RootOutcome::Timer
                } else if reply.rows.is_empty() && reply.completion.is_empty() {
                    RootOutcome::NoOp
                } else {
                    return Err(mismatch(
                        path,
                        &format!(
                            "root control returned {} rows and completion fields {:?}",
                            reply.rows.len(),
                            reply.completion.keys().collect::<Vec<_>>()
                        ),
                    ));
                }
            }
        };
        if outcome.is_some_and(|previous| previous != current) {
            return Err(mismatch(
                path,
                "root control changed its outcome between identical requests",
            ));
        }
        outcome = Some(current);
        if context.read().await? != before {
            return Err(mismatch(
                path,
                "empty root control changed persistent variables or their peer",
            ));
        }
    }
    let entry = context
        .commands
        .entry(path.into())
        .or_insert_with(|| empty_coverage(path.into(), CommandOrigin::Fixture));
    entry.assertions += 6;
    entry.exercise = match outcome {
        Some(RootOutcome::NoOp) => CommandExercise::CheckedNoOp {
            assertions: entry.assertions,
        },
        Some(RootOutcome::ScopeRejection) => CommandExercise::CheckedRejection {
            assertions: entry.assertions,
        },
        Some(RootOutcome::Timer) => CommandExercise::Read { rows: 1 },
        None => return Err(mismatch(path, "root control has no observed outcome")),
    };
    Ok(())
}

/// Only the exact native loop-context failure establishes this negative contract.
fn is_scope_rejection(path: &str, error: &CommandFailure) -> bool {
    matches!(path, "/break" | "/continue")
        && error.command == path
        && error.kind == CommandFailureKind::Trap
        && error.message
            == format!(
                "RouterOS trap while running {path}: {} is not in a loop",
                path.replace('/', ":")
            )
}

/// Observable outcomes remain separate; a context rejection is never a mutation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RootOutcome {
    /// No continuation executed and persistent state was preserved.
    NoOp,
    /// Break/continue rejected their deliberately absent enclosing loop.
    ScopeRejection,
    /// A finite typed elapsed time was returned without changing variables.
    Timer,
}

/// Root failures retain their actual API paths, independently of the environment fixture menu.
fn mismatch(path: &str, message: &str) -> CommandFailure {
    CommandFailure {
        command: path.into(),
        kind: CommandFailureKind::ValueMismatch,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_context_rejection_requires_its_exact_command_kind_and_message() {
        for path in ["/break", "/continue"] {
            let mut error = CommandFailure {
                command: path.into(),
                kind: CommandFailureKind::Trap,
                message: format!(
                    "RouterOS trap while running {path}: {} is not in a loop",
                    path.replace('/', ":")
                ),
            };
            assert!(is_scope_rejection(path, &error));
            assert!(!is_scope_rejection("/do", &error));
            error.message.push_str(" extra program-controlled text");
            assert!(!is_scope_rejection(path, &error));
            error
                .message
                .truncate(error.message.len() - " extra program-controlled text".len());
            error.kind = CommandFailureKind::Permission;
            assert!(!is_scope_rejection(path, &error));
        }
    }

    #[test]
    fn captured_root_assignments_keep_a_positively_created_persistent_variable() {
        let captures: serde_json::Value =
            serde_json::from_str(include_str!("../../../../tests/fixtures/chr-root-variable-noop.json")).unwrap();
        for version in ["7.24.5", "6.49.22"] {
            let calls = captures
                .as_array()
                .unwrap()
                .iter()
                .filter(|call| call["router_os_version"] == version)
                .collect::<Vec<_>>();
            let mut created = false;
            let mut verified = 0;
            for (index, call) in calls.iter().enumerate() {
                match call["command"].as_str().unwrap() {
                    "/execute" => {
                        assert!(call["completion"]["ret"].is_string());
                        created = true;
                    }
                    "/global" | "/local" | "/set" => {
                        assert!(created);
                        assert!(call["traps"].as_array().unwrap().is_empty());
                        assert!(call["completion"].as_object().unwrap().is_empty());
                        let before = &calls[index - 1]["rows"];
                        let after = &calls[index + 1]["rows"];
                        assert_eq!(before, after);
                        assert_eq!(after.as_array().unwrap().len(), 1);
                        assert_eq!(after[0]["name"], "auditRootVariable");
                        assert_eq!(after[0]["value"], "audit-baseline");
                        verified += 1;
                    }
                    _ => {}
                }
            }
            assert_eq!(verified, 3);
        }
    }
}
