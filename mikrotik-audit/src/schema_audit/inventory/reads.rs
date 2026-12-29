// SPDX-License-Identifier: MIT OR Apache-2.0

//! Read-only command probing and monitoring.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use super::super::SchemaAuditReport;
use super::CommandCoverage;
use super::CommandExercise;
use super::CommandFailure;
use super::CommandFailureKind;
use super::CommandOrigin;
use super::DiscoveryStatus;
use super::FixtureRequirement;
use super::PrintSample;
use super::Probe;
use super::mutation;
use super::probe_get;
use super::record_read;

/// Capture the two v6 menus known to disappear soon after bootstrap.
pub(super) async fn probe_drifting_v6_menus(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    typed: &SchemaAuditReport,
) -> BTreeMap<String, PrintSample> {
    let mut samples = BTreeMap::new();
    for menu in ["/radius", "/ip/hotspot"] {
        let print = format!("{menu}/print");
        let Some(entry) = commands.get_mut(&print) else {
            continue;
        };
        if let Some(observation) = typed
            .observations
            .iter()
            .find(|observation| observation.command == print)
        {
            entry.model = Some(observation.model.clone());
            entry.modeled_fields.clone_from(&observation.modeled_fields);
        }
        let response = probe.call(&print, &[]).await;
        if let Ok(rows) = &response
            && !rows.is_empty()
        {
            samples.insert(menu.to_owned(), PrintSample::from_menu_rows(menu, rows));
        }
        record_read(entry, response);
        if let Some(get) = commands.get_mut(&format!("{menu}/get")).filter(|entry| {
            !matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(FixtureRequirement::Hardware)
            )
        }) && let Some(response) = probe_get(probe, get, &samples).await
        {
            record_read(get, response);
        }
    }
    mutation::probe_mutations(probe, commands, &samples, mutation::Cleanup::Preserve).await;
    // These two configured rows can vanish during the remaining early probes.
    // Their reads, getters and safe mutations are already complete here.
    mutation::probe_fixture_removals(probe, commands, &samples).await;
    samples
}

/// Read each menu and immediately exercise getters on its sampled rows.
pub(super) async fn probe_prints_and_getters(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    local: &BTreeSet<String>,
    typed: &SchemaAuditReport,
    priority: Option<&BTreeSet<String>>,
    mut samples: BTreeMap<String, PrintSample>,
) -> BTreeMap<String, PrintSample> {
    let mut print_commands = commands
        .keys()
        .filter(|command| command.ends_with("/print"))
        .cloned()
        .collect::<Vec<_>>();
    if let Some(priority) = priority {
        print_commands.sort_by_key(|command| (print_priority(command, priority), command.clone()));
    }
    for print_command in print_commands {
        let menu = print_command.trim_end_matches("/print");
        if samples.contains_key(menu)
            && commands
                .get(&print_command)
                .is_some_and(|entry| matches!(entry.exercise, CommandExercise::Read { rows } if rows > 0))
        {
            continue;
        }
        let Some(entry) = commands.get_mut(&print_command) else {
            continue;
        };
        // A locally discovered path remains discovered even if its read later fails.
        if local.contains(&entry.command) {
            entry.origin = CommandOrigin::Discovered;
        }
        if let Some(observation) = typed
            .observations
            .iter()
            .find(|observation| observation.command == entry.command)
        {
            entry.model = Some(observation.model.clone());
            entry.modeled_fields.clone_from(&observation.modeled_fields);
        }
        let response = probe.call(&entry.command, &[]).await;
        if let Ok(rows) = &response
            && !rows.is_empty()
        {
            samples.insert(menu.to_owned(), PrintSample::from_menu_rows(menu, rows));
        }
        record_read(entry, response);
        // Jobs and active sessions can disappear during a complete inventory
        // traversal. Probe their getters while the printed item still exists.
        let get_command = format!("{}/get", print_command.trim_end_matches("/print"));
        if let Some(entry) = commands.get_mut(&get_command)
            && !matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(FixtureRequirement::Hardware)
            )
            && matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(_) | CommandExercise::Bootstrap { .. }
            )
            && let Some(response) = probe_get(probe, entry, &samples).await
        {
            record_read(entry, response);
        }
    }
    samples
}

/// Read the two drifting v6 menus first, then all other configured menus.
pub(super) fn print_priority(command: &str, configured: &BTreeSet<String>) -> u8 {
    if matches!(command, "/radius/print" | "/ip/hotspot/print") {
        0
    } else if configured.contains(command) {
        1
    } else {
        2
    }
}

/// Supply the string operands required by the v7 root `/find` command.
pub(super) fn finite_read_attributes(
    command: &str,
    origin: CommandOrigin,
) -> Option<&'static [(&'static str, Option<&'static str>)]> {
    const STRING_FIND: &[(&str, Option<&str>)] = &[("in", Some("audit")), ("key", Some("dit"))];
    if command == "/find" && origin != CommandOrigin::Candidate {
        Some(STRING_FIND)
    } else if command.ends_with("/find") || command.ends_with("/export") || command.ends_with("/recursive-print") {
        Some(&[])
    } else {
        None
    }
}

/// Distinguish a real metadata traversal from an unsupported v6 candidate.
pub(super) fn record_console_inspect(
    commands: &mut BTreeMap<String, CommandCoverage>,
    discovery: DiscoveryStatus,
    inspections: usize,
) {
    if let Some(entry) = commands.get_mut("/console/inspect") {
        entry.exercise = if discovery == DiscoveryStatus::Unsupported {
            CommandExercise::Unavailable(CommandFailure {
                command: entry.command.clone(),
                kind: CommandFailureKind::Unsupported,
                message: "console metadata inspection is unavailable on this RouterOS version".to_owned(),
            })
        } else {
            CommandExercise::Inspected { requests: inspections }
        };
    }
}

/// Bound monitor output to one record; a stream with no row remains explicit.
pub(super) async fn probe_monitor(
    probe: &mut Probe<'_>,
    entry: &mut CommandCoverage,
    samples: &BTreeMap<String, PrintSample>,
) {
    let menu = entry.command.trim_end_matches("/monitor");
    let mut attributes = vec![("once", None)];
    if entry.command == "/interface/monitor-traffic" {
        let Some(name) = samples
            .get("/interface")
            .and_then(|sample| sample.fields.get("name"))
            .map(|field| field.value.as_str())
        else {
            entry.exercise = CommandExercise::NeedsFixture(FixtureRequirement::PopulatedRow);
            return;
        };
        attributes.push(("interface", Some(name)));
    } else if entry.arguments.contains("numbers")
        || (entry.origin == CommandOrigin::Candidate && samples.get(menu).is_some())
    {
        let Some(id) = samples
            .get(menu)
            .and_then(|sample| sample.fields.values().find_map(|field| field.id.as_deref()))
        else {
            entry.exercise = CommandExercise::NeedsFixture(FixtureRequirement::PopulatedRow);
            return;
        };
        attributes.push(("numbers", Some(id)));
    }
    let command = entry.command.clone();
    let response = probe.sample_stream(&command, &attributes).await;
    record_read(entry, response);
    if let CommandExercise::Read { rows } = entry.exercise {
        entry.exercise = CommandExercise::Sampled { rows };
    }
}
