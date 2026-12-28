// SPDX-License-Identifier: MIT OR Apache-2.0

//! Group missing paths by parent without invoking streams or destructive verbs.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use super::plans;
use super::plans::ProbeKind;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::directory::absent_menu;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;

/// One fresh finite print per unique parent replaces many unsafe leaf probes.
pub(super) fn select(version: &str, prior: &SchemaAuditReport) -> Vec<(CommandCoverage, ProbeKind)> {
    let mut parents = BTreeMap::new();
    for entry in plans::missing_candidates(version, prior) {
        let Some((menu, _)) = entry.command.rsplit_once('/') else {
            continue;
        };
        if menu.is_empty() {
            continue;
        }
        let command = format!("{menu}/print");
        parents
            .entry(command.clone())
            .or_insert_with(|| (empty_coverage(command, CommandOrigin::Candidate), ProbeKind::Print));
    }
    parents.into_values().collect()
}

/// Only a fresh version-local trap naming an absent menu closes its missing children.
pub(super) fn expand(version: &str, prior: &SchemaAuditReport, commands: &mut Vec<CommandCoverage>) {
    let missing: Vec<_> = commands
        .iter()
        .filter_map(|entry| match &entry.exercise {
            CommandExercise::Unavailable(failure) => {
                absent_menu(&entry.command, failure).map(|menu| (menu, failure.clone()))
            }
            _ => None,
        })
        .collect();
    let mut recorded: BTreeSet<_> = commands.iter().map(|entry| entry.command.clone()).collect();
    for mut candidate in plans::missing_candidates(version, prior) {
        let Some((menu, _)) = candidate.command.rsplit_once('/') else {
            continue;
        };
        let Some((_, failure)) = missing.iter().find(|(missing, _)| missing == menu) else {
            continue;
        };
        if recorded.insert(candidate.command.clone()) {
            candidate.exercise = CommandExercise::Unavailable(CommandFailure {
                command: candidate.command.clone(),
                kind: failure.kind,
                message: format!("fresh {} reported: {}", failure.command, failure.message),
            });
            commands.push(candidate);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::inventory::CommandFailureKind;
    use crate::schema_audit::inventory::CommandInventory;
    use crate::schema_audit::inventory::DiscoveryStatus;

    fn inventory(version: &str, commands: Vec<CommandCoverage>) -> CommandInventory {
        CommandInventory {
            router: "owned".into(),
            router_os_version: version.into(),
            discovery: DiscoveryStatus::Complete,
            discovery_failures: Vec::new(),
            commands,
        }
    }

    #[test]
    fn missing_streams_and_lifecycle_paths_use_only_a_single_parent_read() {
        let mut prior = SchemaAuditReport::default();
        prior.inventories.push(inventory("7.24.5", vec![]));
        prior.inventories.push(inventory(
            "6.49.22",
            vec![
                empty_coverage("/legacy/scan".into(), CommandOrigin::Discovered),
                empty_coverage("/legacy/download".into(), CommandOrigin::Discovered),
                empty_coverage("/exit".into(), CommandOrigin::Discovered),
            ],
        ));
        let plans = select("7.24.5", &prior);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].0.command, "/legacy/print");
        assert_eq!(plans[0].1, ProbeKind::Print);
        let mut evidence = plans.into_iter().map(|(entry, _)| entry).collect::<Vec<_>>();
        evidence[0].exercise = CommandExercise::Unavailable(CommandFailure {
            command: "/legacy/print".into(),
            kind: CommandFailureKind::Unsupported,
            message: "no such command or directory (legacy)".into(),
        });
        expand("7.24.5", &prior, &mut evidence);
        assert_eq!(evidence.len(), 3);
        assert!(
            evidence
                .iter()
                .all(|entry| matches!(entry.exercise, CommandExercise::Unavailable(_)))
        );
        assert!(evidence.iter().all(|entry| entry.assertions == 0));
        assert!(!evidence.iter().any(|entry| entry.command == "/exit"));
    }

    #[test]
    fn an_absent_print_verb_keeps_missing_children_unresolved() {
        let mut prior = SchemaAuditReport::default();
        prior.inventories.push(inventory("7.24.5", vec![]));
        prior.inventories.push(inventory(
            "6.49.22",
            vec![empty_coverage("/legacy/download".into(), CommandOrigin::Discovered)],
        ));
        let mut print = empty_coverage("/legacy/print".into(), CommandOrigin::Candidate);
        print.exercise = CommandExercise::Unavailable(CommandFailure {
            command: print.command.clone(),
            kind: CommandFailureKind::Unsupported,
            message: "no such command or directory (print)".into(),
        });
        let mut commands = vec![print];
        expand("7.24.5", &prior, &mut commands);
        assert_eq!(commands.len(), 1);
    }
}
