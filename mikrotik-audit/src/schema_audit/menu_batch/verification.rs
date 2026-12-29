// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify retained failures against completed operations.

use std::collections::BTreeSet;

use super::super::SchemaAuditReport;
use super::super::inventory::CommandCoverage;
use super::super::inventory::CommandExercise;

/// A later supporting call cannot erase an earlier failed argument or typed read.
pub(super) fn retained_failures(version: &str, prior: Option<&SchemaAuditReport>) -> BTreeSet<String> {
    let mut paths = BTreeSet::new();
    if let Some(report) = prior {
        for inventory in report
            .inventories
            .iter()
            .filter(|inventory| inventory.router_os_version == version)
        {
            paths.extend(
                inventory
                    .commands
                    .iter()
                    .filter(|entry| !entry.argument_failures.is_empty() || !entry.property_failures.is_empty())
                    .map(|entry| entry.command.clone()),
            );
        }
        for failure in &report.target_failures {
            if failure.router_os_version != version {
                continue;
            }
            let path = failure.message.split(':').next().unwrap_or("");
            if path.starts_with('/') && !path.chars().any(char::is_whitespace) {
                paths.insert(path.into());
            } else if failure.router.starts_with('/') {
                paths.insert(failure.router.clone());
            }
        }
        for failure in &report.decode_failures {
            if failure.router_os_version == version {
                paths.insert(failure.command.clone());
            }
        }
        for failure in &report.coverage_failures {
            if failure.router_os_version == version {
                paths.insert(failure.command.clone());
            }
        }
    }
    paths
}

/// Unique prior paths from this release; command acceptance alone is insufficient.
pub(super) fn verified_paths(version: &str, prior: Option<&SchemaAuditReport>) -> BTreeSet<String> {
    prior
        .into_iter()
        .flat_map(|report| &report.inventories)
        .filter(|inventory| inventory.router_os_version == version)
        .flat_map(|inventory| &inventory.commands)
        // The existing command gate counts completed reads even when empty.
        // Do not label a newly populated fixture as a newly executed command.
        .filter(|entry| {
            matches!(
                entry.exercise,
                CommandExercise::Read { .. } | CommandExercise::Bootstrap { calls: 1.. }
            ) || verified(entry)
        })
        .map(|entry| entry.command.clone())
        .collect()
}

/// Only populated reads or genuinely checked mutations contribute to throughput.
pub(super) fn verified(entry: &CommandCoverage) -> bool {
    match entry.exercise {
        CommandExercise::Read { rows } | CommandExercise::Sampled { rows } => rows > 0 && entry.assertions > 0,
        CommandExercise::ProbedMutation { assertions }
        | CommandExercise::CheckedRejection { assertions }
        | CommandExercise::CheckedNoOp { assertions } => assertions > 0,
        CommandExercise::Bootstrap { calls } => calls > 0 && entry.assertions > 0,
        _ => false,
    }
}
