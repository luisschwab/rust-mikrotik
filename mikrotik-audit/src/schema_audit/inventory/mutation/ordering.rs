// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reorder only known fixture rows.

use std::collections::BTreeMap;

use super::super::CommandCoverage;
use super::super::CommandExercise;
use super::super::CommandFailure;
use super::super::CommandFailureKind;
use super::super::CommandOrigin;
use super::super::FixtureRequirement;
use super::super::PrintSample;
use super::super::Probe;
use crate::schema_audit::ordering::move_plan;
use crate::schema_audit::ordering::moved_before;
use crate::schema_audit::ordering::restored_move;

/// Reorder two audit-created rows and restore their original order.
pub(super) async fn probe_fixture_moves(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
) {
    let paths = movable_commands(commands, samples);
    for path in paths {
        let Some(menu) = path.strip_suffix("/move") else {
            continue;
        };
        let Some(entry) = commands.get_mut(&path) else {
            continue;
        };
        if entry.bootstrap_calls > 0
            || !matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
            )
        {
            continue;
        }
        let Some((first, second)) = samples.get(menu).and_then(|sample| movable_fixture_pair(menu, sample)) else {
            continue;
        };
        let print = format!("{menu}/print");
        let before = match probe.call(&print, &[]).await {
            Ok(rows) => rows,
            Err(failure) => {
                entry.exercise = CommandExercise::Failed(failure);
                continue;
            }
        };
        let Some(plan) = move_plan(menu, &before, first, second) else {
            entry.exercise = CommandExercise::Failed(CommandFailure {
                command: path.clone(),
                kind: CommandFailureKind::ValueMismatch,
                message: format!("{print}: fixture rows no longer have their sampled order"),
            });
            continue;
        };
        if let Err(failure) = probe.call(&path, &plan.attributes(false)).await {
            entry.exercise = CommandExercise::Failed(failure);
            continue;
        }
        let moved = probe.call(&print, &[]).await;
        let restored = probe.call(&path, &plan.attributes(true)).await;
        let original = probe.call(&print, &[]).await;
        entry.exercise = match (moved, restored, original) {
            (Ok(moved), Ok(_), Ok(original))
                if moved_before(menu, &moved, second, first)
                    && restored_move(menu, &original, &before, plan.moved, &plan.restoration) =>
            {
                CommandExercise::ProbedMutation { assertions: 2 }
            }
            (Err(failure), _, _) | (_, Err(failure), _) | (_, _, Err(failure)) => CommandExercise::Failed(failure),
            _ => CommandExercise::Failed(CommandFailure {
                command: path,
                kind: CommandFailureKind::ValueMismatch,
                message: format!("{print}: audit rule order did not move and restore"),
            }),
        };
    }
}

/// Select any locally discovered move command with two audit-owned rows.
pub(super) fn movable_commands(
    commands: &BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
) -> Vec<String> {
    commands
        .values()
        .filter(|entry| entry.origin == CommandOrigin::Discovered)
        .filter(|entry| {
            entry
                .command
                .strip_suffix("/move")
                .and_then(|menu| samples.get(menu).and_then(|sample| movable_fixture_pair(menu, sample)))
                .is_some()
        })
        .map(|entry| entry.command.clone())
        .collect()
}

/// Pick two static fixture rows in their original printed order.
pub(super) fn movable_fixture_pair<'a>(menu: &str, sample: &'a PrintSample) -> Option<(&'a str, &'a str)> {
    for (index, first) in sample.fixture_rows.iter().enumerate() {
        if first.get("dynamic").is_some_and(|value| value == "true") {
            continue;
        }
        let Some(first_id) = first.get(".id") else {
            continue;
        };
        for second in sample.fixture_rows.iter().skip(index + 1) {
            if second.get("dynamic").is_some_and(|value| value == "true") {
                continue;
            }
            let group = match menu {
                "/interface/bridge/port" => Some("bridge"),
                "/routing/isis/interface-template" => Some("instance"),
                _ => None,
            };
            if group.is_some_and(|group| first.get(group).is_none_or(|value| second.get(group) != Some(value))) {
                continue;
            }
            if let Some(second_id) = second.get(".id") {
                return Some((first_id, second_id));
            }
        }
    }
    None
}
