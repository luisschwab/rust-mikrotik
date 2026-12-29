// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify comment mutations through readback.

use std::collections::BTreeMap;

use mikrotik_common::row::Row;

use super::super::CommandCoverage;
use super::super::CommandExercise;
use super::super::CommandFailure;
use super::super::CommandFailureKind;
use super::super::PrintSample;
use super::super::Probe;
use super::fixture_field_restored;
use super::plan;

/// Probe a small allowlist of no-op commands after all typed reads and getter probes.
pub(in crate::schema_audit::inventory) async fn probe_fixture_mutation(
    probe: &mut Probe<'_>,
    entry: &mut CommandCoverage,
    samples: &BTreeMap<String, PrintSample>,
) {
    let Some((menu, leaf)) = entry.command.rsplit_once('/') else {
        return;
    };
    let Some(sample) = samples.get(menu) else {
        return;
    };
    // On 7.24.5 CHR the socksify command accepts a comment but `print` keeps
    // the field unchanged, so a reversible postcondition cannot be proved.
    if leaf == "comment"
        && comment_has_print_readback(menu)
        && sample.fixture_rows.iter().all(|row| !row.contains_key("comment"))
        && let Some(id) = uncommented_fixture_id(sample)
    {
        let menu = menu.to_owned();
        probe_new_comment(probe, entry, &menu, id).await;
        return;
    }
    let Some(plan) = plan(entry, leaf, sample) else {
        return;
    };
    let attributes = plan
        .attributes
        .iter()
        .map(|(key, value)| (*key, Some(value.as_str())))
        .collect::<Vec<_>>();
    if let Err(failure) = probe.call(&entry.command, &attributes).await {
        entry.exercise = CommandExercise::Failed(failure);
        return;
    }
    let print = format!("{menu}/print");
    match probe.call(&print, &[]).await {
        Ok(rows)
            if rows
                .iter()
                .any(|row| row.get(".id") == Some(&plan.id) && plan.expected.matches(row)) => {}
        Ok(_) => {
            entry.exercise = CommandExercise::Failed(CommandFailure {
                command: entry.command.clone(),
                kind: CommandFailureKind::ValueMismatch,
                message: format!("{print}: fixture row postcondition did not match"),
            });
            return;
        }
        Err(failure) => {
            entry.exercise = CommandExercise::Failed(failure);
            return;
        }
    }
    entry.exercise = CommandExercise::ProbedMutation { assertions: 1 };
    if leaf == "set"
        && let Some((field, _)) = plan.attributes.first()
    {
        entry.verified_arguments.insert((*field).to_owned());
    }
}

/// These menus accept a comment call on CHR but omit the value from `print`.
/// Without a readable postcondition, the call cannot earn mutation coverage.
pub(super) fn comment_has_print_readback(menu: &str) -> bool {
    !matches!(
        menu,
        "/ip/socksify"
            | "/ip/ipsec/policy/group"
            | "/ipv6/nd"
            | "/tool/graphing/interface"
            | "/tool/graphing/queue"
            | "/tool/graphing/resource"
    )
}

/// Exercise the comment command on an audit-owned row that starts without a
/// comment, then clear the temporary value before other mutations run.
pub(super) async fn probe_new_comment(probe: &mut Probe<'_>, entry: &mut CommandCoverage, menu: &str, id: &str) {
    const MARKER: &str = "audit-comment-probe";
    if menu == "/ip/socks/access" {
        probe_hidden_socks_comment(probe, entry, id).await;
        return;
    }
    let attributes = [("numbers", Some(id)), ("comment", Some(MARKER))];
    if let Err(failure) = probe.call(&entry.command, &attributes).await {
        // V6 serial help can advertise a CLI command absent from the binary
        // API. Preserve that distinction when the first call rejects it.
        entry.exercise = initial_mutation_failure(failure);
        return;
    }
    let print = format!("{menu}/print");
    let changed = probe.call(&print, &[]).await;
    let restored = probe
        .call(&entry.command, &[("numbers", Some(id)), ("comment", Some(""))])
        .await;
    let final_rows = if restored.is_ok() {
        Some(probe.call(&print, &[]).await)
    } else {
        None
    };
    entry.exercise = match (changed, restored, final_rows) {
        (Ok(changed), Ok(_), Some(Ok(final_rows)))
            if fixture_field_restored(&changed, id, "comment", MARKER)
                && final_rows.iter().any(|row| {
                    row.get(".id").is_some_and(|row_id| row_id == id) && row.get("comment").is_none_or(String::is_empty)
                }) =>
        {
            CommandExercise::ProbedMutation { assertions: 2 }
        }
        (Err(failure), _, _) | (_, Err(failure), _) | (_, _, Some(Err(failure))) => CommandExercise::Failed(failure),
        _ => CommandExercise::Failed(CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::ValueMismatch,
            message: format!("{print}: audit comment did not appear and clear"),
        }),
    };
}

/// V6 SOCKS access prints omit comments, but `get` exposes the stored value.
/// Preserve that value rather than assuming an omitted field means an empty comment.
pub(super) async fn probe_hidden_socks_comment(probe: &mut Probe<'_>, entry: &mut CommandCoverage, id: &str) {
    const GET: &str = "/ip/socks/access/get";
    const MARKER: &str = "audit-comment-probe";
    let getter = [("number", Some(id)), ("value-name", Some("comment"))];
    let before = match probe.call(GET, &getter).await {
        Ok(rows) => rows,
        Err(failure) => {
            entry.exercise = CommandExercise::Failed(failure);
            return;
        }
    };
    let Some(original) = returned_scalar(&before) else {
        entry.exercise = CommandExercise::Failed(CommandFailure {
            command: GET.to_owned(),
            kind: CommandFailureKind::MissingScalar,
            message: "SOCKS comment getter completed without a scalar".to_owned(),
        });
        return;
    };
    if let Err(failure) = probe
        .call(&entry.command, &[("numbers", Some(id)), ("comment", Some(MARKER))])
        .await
    {
        entry.exercise = initial_mutation_failure(failure);
        return;
    }
    let changed = probe.call(GET, &getter).await;
    let restored = probe
        .call(&entry.command, &[("numbers", Some(id)), ("comment", Some(original))])
        .await;
    let after = probe.call(GET, &getter).await;
    entry.exercise = match (changed, restored, after) {
        (Ok(changed), Ok(_), Ok(after))
            if returned_scalar(&changed) == Some(MARKER) && returned_scalar(&after) == Some(original) =>
        {
            CommandExercise::ProbedMutation { assertions: 2 }
        }
        (Err(failure), _, _) | (_, Err(failure), _) | (_, _, Err(failure)) => CommandExercise::Failed(failure),
        _ => CommandExercise::Failed(CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::ValueMismatch,
            message: format!("{GET}: audit comment did not change and restore"),
        }),
    };
}

/// An explicit empty scalar is a readable value; an omitted `ret` is not.
pub(super) fn returned_scalar(rows: &[Row]) -> Option<&str> {
    rows.iter().find_map(|row| row.get("ret").map(String::as_str))
}

/// A rejected first call establishes that an advertised CLI command is not
/// actually available over the binary API on this version.
pub(super) fn initial_mutation_failure(failure: CommandFailure) -> CommandExercise {
    if failure.kind == CommandFailureKind::Unsupported {
        CommandExercise::Unavailable(failure)
    } else {
        CommandExercise::Failed(failure)
    }
}

/// A name marks this row as ours even when it has no comment yet.
pub(super) fn uncommented_fixture_id(sample: &PrintSample) -> Option<&str> {
    sample
        .fixture_rows
        .iter()
        .find(|row| !row.contains_key("comment") && row.get("dynamic").is_none_or(|value| value != "true"))
        .and_then(|row| row.get(".id"))
        .map(String::as_str)
}
