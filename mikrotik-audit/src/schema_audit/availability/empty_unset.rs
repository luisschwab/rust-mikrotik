// SPDX-License-Identifier: MIT OR Apache-2.0

//! Negative contracts need exact metadata and unchanged owned collections.

use core::result::Result as CoreResult;

use mikrotik_client::Client;
use mikrotik_client::RawCallResult;
use mikrotik_common::row::Row;
use mikrotik_types::api::console::ConsoleSyntax;
use mikrotik_types::api::routing::RoutingNexthop;
use tokio::time::timeout;

use super::super::SchemaAuditReport;
use super::super::grammar::empty_unset_definition;
use super::super::inventory::CommandCoverage;
use super::super::inventory::CommandExercise;
use super::super::inventory::CommandFailure;
use super::super::inventory::CommandFailureKind;
use super::super::inventory::failure;
use super::super::peers::record;
use super::ABSENT_ID;
use super::DEADLINE;
use super::ProbeOutcome;

/// State assertions are valid only when every prerequisite supplies its own fresh evidence.
pub(super) async fn probe(
    client: &Client,
    version: &str,
    entry: &mut CommandCoverage,
    report: &mut SchemaAuditReport,
    calls: &mut usize,
) -> ProbeOutcome {
    match check(client, version, entry, report, calls).await {
        Ok(()) => ProbeOutcome::Completed,
        Err(error) => {
            let session_failed = matches!(
                error.kind,
                CommandFailureKind::Transport | CommandFailureKind::Timeout | CommandFailureKind::Authentication
            );
            entry.exercise = CommandExercise::Failed(error);
            if session_failed {
                ProbeOutcome::SessionFailure
            } else {
                ProbeOutcome::InvalidResult
            }
        }
    }
}

/// Nonempty or abbreviated grammars and unrelated populated tables remain fixture work.
async fn check(
    client: &Client,
    version: &str,
    entry: &mut CommandCoverage,
    report: &mut SchemaAuditReport,
    calls: &mut usize,
) -> CoreResult<(), CommandFailure> {
    let menu = entry
        .command
        .strip_suffix("/unset")
        .ok_or_else(|| mismatch(&entry.command, "unset suffix missing"))?;
    let path = format!("{},unset,value-name", menu.trim_start_matches('/').replace('/', ","));
    let grammar = call(
        client,
        "/console/inspect",
        &[("request", Some("syntax")), ("path", Some(&path))],
        calls,
    )
    .await?;
    let grammar = record::<ConsoleSyntax>(report, version, "/console/inspect", &grammar.rows)
        .map_err(|_| mismatch("/console/inspect", "unset grammar did not strictly decode"))?;
    if !empty_unset_definition(&grammar) {
        return Ok(());
    }
    let print = format!("{menu}/print");
    let Some(before) = owned_state(client, version, &print, report, calls).await? else {
        return Ok(());
    };
    match call(
        client,
        &entry.command,
        &[
            ("numbers", Some(ABSENT_ID)),
            ("value-name", Some("__audit_absent_property__")),
        ],
        calls,
    )
    .await
    {
        Err(error) if expected_rejection(&error) => {}
        Err(error) if error.kind == CommandFailureKind::Unsupported => {
            entry.exercise = CommandExercise::Unavailable(error);
            return Ok(());
        }
        Err(error) => return Err(error),
        Ok(_) => {
            return Err(mismatch(
                &entry.command,
                "empty unset grammar accepted an unknown property",
            ));
        }
    }
    let after = owned_state(client, version, &print, report, calls).await?;
    if !unchanged_collection(&before, after.as_deref()) {
        return Err(mismatch(&entry.command, "rejected unset changed the owned collection"));
    }
    // Grammar, pre-state, exact rejection, and post-state are independent assertions.
    // No field values or writable arguments are inferred from this negative contract.
    entry.assertions += 4;
    entry.exercise = CommandExercise::CheckedRejection {
        assertions: entry.assertions,
    };
    Ok(())
}

/// Preserve every native column, including IDs and runtime counters; missing state is never proof.
fn unchanged_collection(before: &[Row], after: Option<&[Row]>) -> bool {
    after.is_some_and(|after| before == after)
}

/// Decode populated nexthops strictly; other menus still require an empty table.
async fn owned_state(
    client: &Client,
    version: &str,
    print: &str,
    report: &mut SchemaAuditReport,
    calls: &mut usize,
) -> CoreResult<Option<Vec<Row>>, CommandFailure> {
    let mut rows = call(client, print, &[], calls).await?.rows;
    if !rows.is_empty() {
        if print != "/routing/nexthop/print" {
            return Ok(None);
        }
        // The guest itself is owned. A closed property grammar makes this a
        // rejection contract; all existing values must survive the rejected call.
        record::<RoutingNexthop>(report, version, print, &rows)
            .map_err(|_| mismatch(print, "owned nexthop state did not strictly decode"))?;
    }
    rows.sort();
    Ok(Some(rows))
}

/// The property rejection must precede item lookup; an absent-row trap is not proof.
pub(super) fn expected_rejection(error: &CommandFailure) -> bool {
    error.kind == CommandFailureKind::Trap && error.message.ends_with("input does not match any value of value-name")
}

/// Keep every metadata, print, and negative request finite and count actual calls.
pub(super) async fn call(
    client: &Client,
    command: &str,
    attributes: &[(&str, Option<&str>)],
    calls: &mut usize,
) -> CoreResult<RawCallResult, CommandFailure> {
    *calls += 1;
    timeout(DEADLINE, client.call_with_completion(command, attributes))
        .await
        .map_err(|_| CommandFailure {
            command: command.into(),
            kind: CommandFailureKind::Timeout,
            message: "checked empty-table contract deadline exceeded".into(),
        })?
        .map_err(|error| failure(command, &error))
}

/// Preserve the exact prerequisite or operation that violated its contract.
pub(super) fn mismatch(command: &str, message: &str) -> CommandFailure {
    CommandFailure {
        command: command.into(),
        kind: CommandFailureKind::ValueMismatch,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct NativeState {
        before: Vec<Row>,
        after: Vec<Row>,
    }

    #[test]
    fn native_nexthop_rejections_preserve_every_row_and_counter() {
        let captures: Vec<NativeState> =
            serde_json::from_str(include_str!("../../../tests/fixtures/chr-nexthop-rejection-state.json")).unwrap();
        assert_eq!(captures.len(), 2);
        for mut capture in captures {
            capture.before.sort();
            capture.after.sort();
            assert!(!capture.before.is_empty());
            let mut report = SchemaAuditReport::default();
            assert!(
                record::<RoutingNexthop>(&mut report, "native-fixture", "/routing/nexthop/print", &capture.before)
                    .is_ok()
            );
            assert!(unchanged_collection(&capture.before, Some(&capture.after)));
            assert!(!unchanged_collection(&capture.before, None));
            let mut changed = capture.after.clone();
            changed[0].insert("immediate-gw.flap-count".into(), "0".into());
            assert!(!unchanged_collection(&capture.before, Some(&changed)));
            changed = capture.after.clone();
            changed[0].insert("reachable".into(), "false".into());
            assert!(!unchanged_collection(&capture.before, Some(&changed)));
            changed = capture.after.clone();
            changed.pop();
            assert!(!unchanged_collection(&capture.before, Some(&changed)));
            changed = capture.after.clone();
            changed[0].insert("__unmodeled_column__".into(), "unexpected".into());
            assert!(
                record::<RoutingNexthop>(&mut report, "native-fixture", "/routing/nexthop/print", &changed).is_err()
            );
        }
    }

    #[test]
    fn absent_items_and_generic_argument_traps_do_not_close_empty_grammar_contracts() {
        let mut error = CommandFailure {
            command: "/owned/unset".into(),
            kind: CommandFailureKind::Trap,
            message: "RouterOS trap: no such item".into(),
        };
        assert!(!expected_rejection(&error));
        error.message = "input does not match any value of value-name".into();
        assert!(expected_rejection(&error));
        error.kind = CommandFailureKind::Timeout;
        assert!(!expected_rejection(&error));
    }
}
