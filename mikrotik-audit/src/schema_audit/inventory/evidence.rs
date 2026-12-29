// SPDX-License-Identifier: MIT OR Apache-2.0

//! Merge discovery and bootstrap evidence.

use std::collections::BTreeMap;

use mikrotik_qemu_runner::MikrotikDConfig;

use super::CommandCoverage;
use super::CommandExercise;
use super::CommandInventory;
use super::CommandOrigin;
use super::empty_coverage;

/// Attach configured calls and their inferred cleanup paths to the inventory.
pub(super) fn seed_bootstrap_commands(commands: &mut BTreeMap<String, CommandCoverage>, config: &MikrotikDConfig) {
    let mut bootstrap = BTreeMap::<String, (usize, usize)>::new();
    for command in &config.bootstrap {
        if let Some(remove) = inferred_remove_path(&command.command) {
            commands
                .entry(remove.clone())
                .or_insert_with(|| empty_coverage(remove, CommandOrigin::Candidate));
        }
        let counts = bootstrap.entry(command.command.clone()).or_default();
        counts.0 += 1;
        counts.1 += usize::from(command.expectation.is_some());
    }
    for (command, (calls, assertions)) in bootstrap {
        let entry = commands
            .entry(command.clone())
            .or_insert_with(|| empty_coverage(command, CommandOrigin::Fixture));
        entry.bootstrap_calls = calls;
        entry.exercise = CommandExercise::Bootstrap { calls };
        entry.assertions = assertions;
    }
}

/// V6 has no API command tree before serial help, but a configured `add` row
/// gives us a safe candidate `remove` path for that audit-owned row.
pub(super) fn inferred_remove_path(command: &str) -> Option<String> {
    command.strip_suffix("/add").map(|menu| format!("{menu}/remove"))
}

/// Preserve verified pre-discovery commands while attaching the exact v6 CLI
/// command grammar and any additional later probe results.
pub(super) fn merge_pre_discovery_evidence(before: CommandInventory, mut after: CommandInventory) -> CommandInventory {
    let mut commands = before
        .commands
        .into_iter()
        .map(|entry| (entry.command.clone(), entry))
        .collect::<BTreeMap<_, _>>();
    for later in after.commands.drain(..) {
        match commands.get_mut(&later.command) {
            Some(earlier) => {
                earlier.origin = later.origin;
                earlier.arguments.extend(later.arguments);
                earlier.readable_properties.extend(later.readable_properties);
                earlier.unsettable_properties.extend(later.unsettable_properties);
                earlier.observed_fields.extend(later.observed_fields);
                earlier.returned_properties.extend(later.returned_properties);
                earlier.verified_properties.extend(later.verified_properties);
                earlier.verified_arguments.extend(later.verified_arguments);
                earlier.unmodeled_properties.extend(later.unmodeled_properties);
                earlier.unobserved_model_fields.extend(later.unobserved_model_fields);
                earlier.argument_failures.extend(later.argument_failures);
                earlier.property_failures.extend(later.property_failures);
                earlier.bootstrap_calls = earlier.bootstrap_calls.max(later.bootstrap_calls);
                earlier.assertions = earlier.assertions.max(later.assertions);
                if earlier.model.is_none() {
                    earlier.model = later.model;
                }
                earlier.modeled_fields.extend(later.modeled_fields);
                let earlier_is_stronger = match (&earlier.exercise, &later.exercise) {
                    (CommandExercise::Read { rows: first }, CommandExercise::Read { rows: second }) => first > second,
                    (
                        CommandExercise::ProbedMutation { assertions: first },
                        CommandExercise::ProbedMutation { assertions: second },
                    )
                    | (
                        CommandExercise::CheckedRejection { assertions: first },
                        CommandExercise::CheckedRejection { assertions: second },
                    )
                    | (
                        CommandExercise::CheckedNoOp { assertions: first },
                        CommandExercise::CheckedNoOp { assertions: second },
                    ) => first > second,
                    _ => false,
                };
                if !earlier_is_stronger && (!positive_exercise(&earlier.exercise) || positive_exercise(&later.exercise))
                {
                    earlier.exercise = later.exercise;
                }
            }
            None => {
                commands.insert(later.command.clone(), later);
            }
        }
    }
    after.commands = commands.into_values().collect();
    after
}

/// Successful work on a row remains evidence even if that row disappears
/// before the later serial walk completes.
pub(super) fn positive_exercise(exercise: &CommandExercise) -> bool {
    matches!(
        exercise,
        CommandExercise::Inspected { .. }
            | CommandExercise::Bootstrap { .. }
            | CommandExercise::Read { .. }
            | CommandExercise::Sampled { .. }
            | CommandExercise::ProbedMutation { .. }
            | CommandExercise::CheckedRejection { assertions: 1.. }
            | CommandExercise::CheckedNoOp { assertions: 1.. }
    )
}

/// A changed row count is expected when the early pass verified its removal.
pub(super) fn deliberately_removed(inventory: &CommandInventory, print: &str) -> bool {
    let Some(menu) = print.strip_suffix("/print") else {
        return false;
    };
    let remove = format!("{menu}/remove");
    inventory.commands.iter().any(|entry| {
        entry.command == remove
            && matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions > 0)
    })
}
