// SPDX-License-Identifier: MIT OR Apache-2.0

//! Remove only explicitly owned fixture rows.

use std::collections::BTreeMap;

use super::super::CommandCoverage;
use super::super::CommandExercise;
use super::super::CommandFailure;
use super::super::CommandFailureKind;
use super::super::FixtureRequirement;
use super::super::PrintSample;
use super::super::Probe;

/// Remove synthetic rows only after every read and non-destructive mutation.
pub(in crate::schema_audit::inventory) async fn probe_fixture_removals(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
) {
    let mut paths = commands
        .values()
        .filter(|entry| {
            entry.bootstrap_calls == 0
                && entry.command.ends_with("/remove")
                && matches!(
                    entry.exercise,
                    CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
                )
        })
        .map(|entry| entry.command.clone())
        .collect::<Vec<_>>();
    // Child menus usually own rows referenced by their parent. Remove them first.
    paths.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| a.cmp(b))
    });
    for path in paths {
        let Some(menu) = path.strip_suffix("/remove") else {
            continue;
        };
        // Aggregate interface rows also appear in family-specific menus.
        if menu == "/interface" {
            continue;
        }
        let Some(id) = samples.get(menu).and_then(removable_fixture_id) else {
            continue;
        };
        let Some(entry) = commands.get_mut(&path) else {
            continue;
        };
        if let Err(failure) = probe.call(&entry.command, &[("numbers", Some(id))]).await {
            entry.exercise = CommandExercise::Failed(failure);
            continue;
        }
        let print = format!("{menu}/print");
        match probe.call(&print, &[]).await {
            Ok(rows) if rows.iter().all(|row| row.get(".id") != Some(id)) => {
                entry.exercise = CommandExercise::ProbedMutation { assertions: 1 };
            }
            Ok(_) => {
                entry.exercise = CommandExercise::Failed(CommandFailure {
                    command: entry.command.clone(),
                    kind: CommandFailureKind::ValueMismatch,
                    message: format!("{print}: removed fixture row is still present"),
                });
            }
            Err(failure) => entry.exercise = CommandExercise::Failed(failure),
        }
    }
}

/// Exclude dynamic rows from generic removal; `/routing/id` rejected this call.
pub(super) fn removable_fixture_id(sample: &PrintSample) -> Option<&String> {
    sample
        .fixture_rows
        .iter()
        .rev()
        .find(|row| row.get("dynamic").is_none_or(|value| value != "true"))
        .and_then(|row| row.get(".id"))
}
