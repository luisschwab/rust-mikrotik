// SPDX-License-Identifier: MIT OR Apache-2.0

//! Version-local work selection; other versions supply candidate names, never proof.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use super::super::SchemaAuditReport;
use super::super::inventory::CommandCoverage;
use super::super::inventory::CommandExercise;
use super::super::inventory::CommandOrigin;
use super::super::inventory::FixtureRequirement;
use super::super::inventory::empty_coverage;
use super::super::inventory::root_value_fixture;

/// A finite read or item-specific operation with a deliberately absent selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbeKind {
    /// Ordinary finite print, without follow or interval arguments.
    Print,
    /// Read a property from a row that cannot exist in this fresh guest.
    Get,
    /// Item mutation with an explicit nonexistent ID; never a whole-menu operation.
    Item,
    /// A pure root value helper with fixed public operands and a scalar contract.
    RootValue,
    /// Deliberately invalid operands test a missing finite command's existence only.
    MissingCommand,
    /// Empty unset grammar checked against an empty fresh collection.
    EmptyUnset,
    /// Advertised getters checked against an empty fresh collection.
    EmptyGet,
}

/// Select a bounded operation, excluding lifecycle and interactive commands.
/// Reset needs a real owned row: some routing menus do not complete when given
/// an absent selector, so their availability belongs in the checked fixtures.
fn kind(entry: &CommandCoverage) -> Option<ProbeKind> {
    if root_value_fixture(&entry.command).is_some() {
        return Some(ProbeKind::RootValue);
    }
    match entry.command.rsplit('/').next()? {
        "print" => Some(ProbeKind::Print),
        "get" => Some(ProbeKind::Get),
        "set" | "remove" | "disable" | "enable" | "comment" | "unset" | "move" | "reset-counters"
            if entry.arguments.contains("numbers") =>
        {
            Some(ProbeKind::Item)
        }
        _ => None,
    }
}

/// Apply the same positive execution definition as the cross-version gate.
fn resolved(entry: &CommandCoverage) -> bool {
    match entry.exercise {
        CommandExercise::Unavailable(_) | CommandExercise::ConsoleOnly | CommandExercise::Read { .. } => true,
        CommandExercise::Inspected { requests } => requests > 0,
        CommandExercise::Sampled { rows } => rows > 0,
        CommandExercise::Bootstrap { calls } => calls > 0,
        CommandExercise::ProbedMutation { assertions }
        | CommandExercise::CheckedRejection { assertions }
        | CommandExercise::CheckedNoOp { assertions } => assertions > 0,
        CommandExercise::NeedsFixture(FixtureRequirement::Hardware) => true,
        _ => false,
    }
}

/// Combine exact-version entries with missing software paths from the saved tree union.
pub(super) fn select(version: &str, prior: &SchemaAuditReport) -> Vec<(CommandCoverage, ProbeKind)> {
    let mut metadata: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in prior.inventories.iter().flat_map(|inventory| &inventory.commands) {
        if matches!(
            entry.exercise,
            CommandExercise::ConsoleOnly | CommandExercise::NeedsFixture(FixtureRequirement::Hardware)
        ) {
            continue;
        }
        if entry.origin == CommandOrigin::Discovered
            || resolved(entry) && !matches!(entry.exercise, CommandExercise::Unavailable(_))
        {
            metadata
                .entry(entry.command.clone())
                .or_default()
                .extend(entry.arguments.iter().cloned());
        }
    }
    let mut local: BTreeMap<_, _> = prior
        .inventories
        .iter()
        .filter(|inventory| inventory.router_os_version == version)
        .flat_map(|inventory| &inventory.commands)
        .map(|entry| (entry.command.clone(), entry.clone()))
        .collect();
    for (command, arguments) in metadata {
        local.entry(command.clone()).or_insert_with(|| {
            let mut entry = empty_coverage(command, CommandOrigin::Candidate);
            entry.arguments = arguments;
            entry
        });
    }
    local
        .into_values()
        .filter(|entry| !resolved(entry))
        .filter_map(|entry| kind(&entry).map(|kind| (entry, kind)))
        .collect()
}

/// Other versions never supply grammar evidence, and v6 has no console inspector.
pub(super) fn select_empty_unset(version: &str, prior: &SchemaAuditReport) -> Vec<(CommandCoverage, ProbeKind)> {
    if !version.starts_with("7.") {
        return Vec::new();
    }
    prior
        .inventories
        .iter()
        .filter(|inventory| inventory.router_os_version == version)
        .flat_map(|inventory| &inventory.commands)
        .filter(|entry| {
            !resolved(entry)
                && entry.origin == CommandOrigin::Discovered
                && entry.command.ends_with("/unset")
                && entry.arguments.contains("numbers")
                && entry.arguments.contains("value-name")
        })
        .map(|entry| (entry.clone(), ProbeKind::EmptyUnset))
        .collect()
}

/// Exact release metadata supplies property names; other releases never supply proof.
pub(super) fn select_empty_get(version: &str, prior: &SchemaAuditReport) -> Vec<(CommandCoverage, ProbeKind)> {
    prior
        .inventories
        .iter()
        .filter(|inventory| inventory.router_os_version == version)
        .flat_map(|inventory| &inventory.commands)
        .filter(|entry| {
            !resolved(entry)
                && entry.command.ends_with("/get")
                && entry.arguments.contains("number")
                && entry.arguments.contains("value-name")
        })
        .map(|entry| {
            let mut fresh = entry.clone();
            fresh.exercise = CommandExercise::NeedsFixture(FixtureRequirement::PopulatedRow);
            fresh.property_failures.clear();
            fresh.argument_failures.clear();
            (fresh, ProbeKind::EmptyGet)
        })
        .collect()
}

/// Reprobe only paths missing from this version; exclude streams and lifecycle actions.
pub(super) fn select_missing(version: &str, prior: &SchemaAuditReport) -> Vec<(CommandCoverage, ProbeKind)> {
    missing_candidates(version, prior)
        .into_iter()
        .filter(|entry| missing_command_is_finite(&entry.command))
        .map(|entry| (entry, ProbeKind::MissingCommand))
        .collect()
}

/// Other releases contribute path names and argument metadata, never absence proof.
pub(super) fn missing_candidates(version: &str, prior: &SchemaAuditReport) -> Vec<CommandCoverage> {
    let local: BTreeSet<_> = prior
        .inventories
        .iter()
        .filter(|inventory| inventory.router_os_version == version)
        .flat_map(|inventory| &inventory.commands)
        .map(|entry| entry.command.as_str())
        .collect();
    let mut candidates = BTreeMap::new();
    for entry in prior.inventories.iter().flat_map(|inventory| &inventory.commands) {
        if local.contains(entry.command.as_str())
            || matches!(
                entry.exercise,
                CommandExercise::ConsoleOnly | CommandExercise::NeedsFixture(FixtureRequirement::Hardware)
            )
        {
            continue;
        }
        if !(entry.origin == CommandOrigin::Discovered
            || resolved(entry) && !matches!(entry.exercise, CommandExercise::Unavailable(_)))
        {
            continue;
        }
        let candidate = candidates
            .entry(entry.command.clone())
            .or_insert_with(|| empty_coverage(entry.command.clone(), CommandOrigin::Candidate));
        candidate.arguments.extend(entry.arguments.iter().cloned());
    }
    candidates.into_values().collect()
}

/// Test locally discovered finite paths outside the existing item/read probes.
/// Unknown operands prevent accidental default configuration changes. A trap
/// may occur before a stub handler runs, so only explicit absence closes work.
pub(super) fn select_finite(version: &str, prior: &SchemaAuditReport) -> Vec<(CommandCoverage, ProbeKind)> {
    prior
        .inventories
        .iter()
        .filter(|inventory| inventory.router_os_version == version)
        .flat_map(|inventory| &inventory.commands)
        .filter(|entry| !resolved(entry) && kind(entry).is_none() && missing_command_is_finite(&entry.command))
        .map(|entry| {
            let mut fresh = entry.clone();
            fresh.exercise = CommandExercise::NeedsFixture(FixtureRequirement::Configuration);
            fresh.property_failures.clear();
            fresh.argument_failures.clear();
            (fresh, ProbeKind::MissingCommand)
        })
        .collect()
}

/// Explicit finite operations; terminal streams and lifecycle actions need their own fixtures.
fn missing_command_is_finite(command: &str) -> bool {
    matches!(
        command.rsplit('/').next(),
        Some(
            "add"
                | "set"
                | "get"
                | "unset"
                | "remove"
                | "enable"
                | "disable"
                | "comment"
                | "move"
                | "reset"
                | "find"
                | "export"
                | "reset-counters"
                | "reset-counters-all"
                | "refresh"
                | "monitor"
                | "hw-info"
                | "country-info"
                | "country-list"
                | "possible-channels"
                | "allowed-channels"
                | "default-scan-list"
                | "scan-list"
                | "info"
                | "get-status"
                | "qkd-get-status"
                | "get-key-cached"
                | "head"
                | "tail"
                | "copy"
                | "trim"
                | "export-db"
                | "export-pub-key"
                | "refresh-all"
                | "resend"
                | "resend-all"
                | "take"
                | "reselect-channel"
                | "provision"
                | "reoptimize"
                | "vacuum-db"
                | "save"
                | "generate-key"
                | "import"
                | "import-db"
        )
    )
}

#[cfg(test)]
mod tests {
    use super::super::super::inventory::CommandFailure;
    use super::super::super::inventory::CommandFailureKind;
    use super::super::super::inventory::CommandInventory;
    use super::super::super::inventory::DiscoveryStatus;
    use super::*;

    #[test]
    fn empty_get_selection_is_local_and_skips_resolved_commands() {
        let mut entry = empty_coverage("/owned/get".into(), CommandOrigin::Discovered);
        entry.arguments.extend(["number".into(), "value-name".into()]);
        let mut report = SchemaAuditReport::default();
        report.inventories.push(CommandInventory {
            router: "owned".into(),
            router_os_version: "7.24.5".into(),
            discovery: DiscoveryStatus::Complete,
            discovery_failures: Vec::new(),
            commands: vec![entry],
        });
        assert_eq!(select_empty_get("7.24.5", &report).len(), 1);
        assert!(select_empty_get("7.20.7", &report).is_empty());
        assert!(select_empty_get("6.49.22", &report).is_empty());
        let mut legacy = report.clone();
        legacy.inventories[0].router_os_version = "6.49.22".into();
        assert_eq!(select_empty_get("6.49.22", &legacy).len(), 1);
        report.inventories[0].commands[0].exercise = CommandExercise::Read { rows: 0 };
        assert!(select_empty_get("7.24.5", &report).is_empty());
    }

    #[test]
    fn finite_local_pass_excludes_verified_paths_streams_and_lifecycle() {
        let mut report = SchemaAuditReport::default();
        let mut entries: Vec<_> = [
            "/mpls/ldp/neighbor/add",
            "/mpls/ldp/neighbor/reset",
            "/system/reboot",
            "/interface/listen",
            "/queue/simple/remove",
        ]
        .map(|path| empty_coverage(path.into(), CommandOrigin::Discovered))
        .into();
        entries[4].arguments.insert("numbers".into());
        report.inventories.push(CommandInventory {
            router: "owned".into(),
            router_os_version: "7.24.5".into(),
            discovery: DiscoveryStatus::Complete,
            discovery_failures: Vec::new(),
            commands: entries,
        });
        assert_eq!(select_finite("7.24.5", &report).len(), 2);
        assert!(select_finite("6.49.22", &report).is_empty());
        report.inventories[0].commands[0].exercise = CommandExercise::Unavailable(CommandFailure {
            command: "/mpls/ldp/neighbor/add".into(),
            kind: CommandFailureKind::Unsupported,
            message: "no such command".into(),
        });
        assert_eq!(select_finite("7.24.5", &report).len(), 1);
    }

    #[test]
    fn grammar_rejection_selection_requires_local_discovery_and_excludes_v6() {
        let mut entry = empty_coverage("/owned/unset".into(), CommandOrigin::Discovered);
        entry.arguments.extend(["numbers".into(), "value-name".into()]);
        let mut report = SchemaAuditReport::default();
        report.inventories.push(CommandInventory {
            router: "owned".into(),
            router_os_version: "7.24.5".into(),
            discovery: DiscoveryStatus::Complete,
            discovery_failures: Vec::new(),
            commands: vec![entry],
        });
        assert_eq!(select_empty_unset("7.24.5", &report).len(), 1);
        assert!(select_empty_unset("7.23", &report).is_empty());
        assert!(select_empty_unset("6.49.22", &report).is_empty());
        report.inventories[0].commands[0].origin = CommandOrigin::Candidate;
        assert!(select_empty_unset("7.24.5", &report).is_empty());
        report.inventories[0].commands[0].origin = CommandOrigin::Discovered;
        report.inventories[0].commands[0].exercise = CommandExercise::CheckedRejection { assertions: 4 };
        assert!(select_empty_unset("7.24.5", &report).is_empty());
    }

    #[test]
    fn missing_pass_requires_cross_version_evidence_and_excludes_streams_and_lifecycle() {
        let mut report = SchemaAuditReport::default();
        report.inventories.push(CommandInventory {
            router: "owned".into(),
            router_os_version: "6.49.22".into(),
            discovery: DiscoveryStatus::Complete,
            discovery_failures: Vec::new(),
            commands: [
                "/routing/mme/network/add",
                "/routing/mme/export",
                "/interface/listen",
                "/system/reboot",
                "/system/reset-configuration",
                "/interface/wireless/scan",
            ]
            .map(|command| empty_coverage(command.into(), CommandOrigin::Discovered))
            .into(),
        });
        let candidates = select_missing("7.24.5", &report);
        assert_eq!(candidates.len(), 2);
        assert!(
            candidates
                .iter()
                .all(|(entry, kind)| entry.origin == CommandOrigin::Candidate
                    && *kind == ProbeKind::MissingCommand
                    && matches!(entry.exercise, CommandExercise::NeedsFixture(_)))
        );
        assert!(select_missing("6.49.22", &report).is_empty());
        report.inventories[0].commands[0].exercise = CommandExercise::NeedsFixture(FixtureRequirement::Hardware);
        assert_eq!(select_missing("7.24.5", &report).len(), 1);
    }

    #[test]
    fn item_probes_require_explicit_numbers_and_cannot_select_lifecycle_commands() {
        let mut entry = empty_coverage("/system/reset-configuration".into(), CommandOrigin::Discovered);
        entry.arguments.insert("numbers".into());
        assert_eq!(kind(&entry), None);
        entry.command = "/queue/simple/remove".into();
        assert_eq!(kind(&entry), Some(ProbeKind::Item));
        entry.arguments.clear();
        assert_eq!(kind(&entry), None);
        for command in [
            "/file/add",
            "/tool/torch",
            "/interface/listen",
            "/disk/format",
            "/system/reboot",
            "/routing/ospf/area/reset",
        ] {
            entry.command = command.into();
            assert_eq!(kind(&entry), None);
        }
    }

    #[test]
    fn root_value_selection_excludes_passwords_and_stateful_script_control() {
        for path in ["/len", "/typeof", "/tonum", "/nothing"] {
            let entry = empty_coverage(path.into(), CommandOrigin::Discovered);
            assert_eq!(kind(&entry), Some(ProbeKind::RootValue));
        }
        for path in ["/password", "/quit", "/global", "/local", "/undo", "/system/reboot"] {
            let entry = empty_coverage(path.into(), CommandOrigin::Discovered);
            assert_eq!(kind(&entry), None);
        }
    }

    #[test]
    fn another_version_supplies_candidates_but_does_not_close_local_work() {
        let mut entry = empty_coverage("/queue/simple/remove".into(), CommandOrigin::Discovered);
        entry.arguments.insert("numbers".into());
        entry.exercise = CommandExercise::ProbedMutation { assertions: 2 };
        let mut report = SchemaAuditReport::default();
        report.inventories.push(CommandInventory {
            router: "owned".into(),
            router_os_version: "7.24.5".into(),
            discovery: DiscoveryStatus::Complete,
            discovery_failures: Vec::new(),
            commands: vec![entry],
        });
        assert!(select("7.24.5", &report).is_empty());
        let candidates = select("6.49.22", &report);
        assert_eq!(candidates.len(), 1);
        assert!(matches!(candidates[0].0.exercise, CommandExercise::NeedsFixture(_)));
        assert_eq!(candidates[0].0.origin, CommandOrigin::Candidate);
        assert_eq!(candidates[0].1, ProbeKind::Item);
    }
}
