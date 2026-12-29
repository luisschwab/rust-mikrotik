// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reversible item and service port toggles.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_common::row::Row;

use super::super::CommandCoverage;
use super::super::CommandExercise;
use super::super::CommandFailure;
use super::super::CommandFailureKind;
use super::super::CommandOrigin;
use super::super::FixtureRequirement;
use super::super::PrintSample;
use super::super::Probe;
use super::fixture_field_restored;
use super::initial_mutation_failure;

/// Reapply the disabled flag on RouterOS-owned helper rows. These built-in
/// rows cannot be marked as audit fixtures, but an identical value and an
/// immediate readback make this a bounded, state-preserving API probe.
pub(super) async fn probe_builtin_service_ports(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
) {
    for menu in ["/ip/firewall/service-port", "/ip/hotspot/service-port"] {
        let path = format!("{menu}/set");
        let Some(entry) = commands.get_mut(&path) else {
            continue;
        };
        if entry.origin != CommandOrigin::Discovered
            || entry.bootstrap_calls > 0
            || !matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
            )
            || !entry.arguments.contains("disabled")
        {
            continue;
        }
        let print = format!("{menu}/print");
        let rows = match probe.call(&print, &[]).await {
            Ok(rows) => rows,
            Err(failure) => {
                entry.exercise = CommandExercise::Failed(failure);
                continue;
            }
        };
        let Some((id, disabled)) = builtin_service_port_row(&rows) else {
            continue;
        };
        if let Err(failure) = probe
            .call(&path, &[("numbers", Some(id)), ("disabled", Some(disabled))])
            .await
        {
            entry.exercise = initial_mutation_failure(failure);
            continue;
        }
        entry.exercise = match probe.call(&print, &[]).await {
            Ok(rows) if fixture_field_restored(&rows, id, "disabled", disabled) => {
                entry.verified_arguments.insert("disabled".to_owned());
                CommandExercise::ProbedMutation { assertions: 1 }
            }
            Ok(_) => CommandExercise::Failed(CommandFailure {
                command: path,
                kind: CommandFailureKind::ValueMismatch,
                message: format!("{print}: built-in service port disabled state changed"),
            }),
            Err(failure) => CommandExercise::Failed(failure),
        };
    }
}

/// Select a RouterOS-owned helper with a stable boolean state and item ID.
pub(super) fn builtin_service_port_row(rows: &[Row]) -> Option<(&str, &str)> {
    rows.iter().find_map(|row| {
        let name = row.get("name")?;
        let disabled = row.get("disabled")?;
        let id = row.get(".id")?;
        (!name.starts_with("audit") && matches!(disabled.as_str(), "true" | "false"))
            .then_some((id.as_str(), disabled.as_str()))
    })
}

/// Change one built-in helper only long enough to assert both transitions.
pub(super) async fn probe_builtin_service_port_toggles(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
) {
    for menu in ["/ip/firewall/service-port", "/ip/hotspot/service-port"] {
        let enable = format!("{menu}/enable");
        let disable = format!("{menu}/disable");
        if [enable.as_str(), disable.as_str()].into_iter().any(|path| {
            !commands.get(path).is_some_and(|entry| {
                entry.origin == CommandOrigin::Discovered
                    && entry.bootstrap_calls == 0
                    && matches!(
                        entry.exercise,
                        CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
                    )
            })
        }) {
            continue;
        }
        let print = format!("{menu}/print");
        let Ok(rows) = probe.call(&print, &[]).await else {
            continue;
        };
        let Some((id, original)) = builtin_service_port_row(&rows) else {
            continue;
        };
        let (first, inverse, changed) = if original == "true" {
            (&enable, &disable, "false")
        } else {
            (&disable, &enable, "true")
        };
        let attributes = [("numbers", Some(id))];
        if let Err(failure) = probe.call(first, &attributes).await {
            if let Some(entry) = commands.get_mut(first) {
                entry.exercise = initial_mutation_failure(failure);
            }
            continue;
        }
        let changed_rows = probe.call(&print, &[]).await;
        let restored = probe.call(inverse, &attributes).await;
        let restored_rows = probe.call(&print, &[]).await;
        let result = match (changed_rows, restored, restored_rows) {
            (Ok(changed_rows), Ok(_), Ok(restored_rows))
                if row_has_disabled(&changed_rows, id, changed) && row_has_disabled(&restored_rows, id, original) =>
            {
                Ok(())
            }
            (_, Err(failure), _) | (Err(failure), _, _) | (_, _, Err(failure)) => Err(failure),
            _ => Err(CommandFailure {
                command: first.clone(),
                kind: CommandFailureKind::ValueMismatch,
                message: format!("{print}: built-in service port did not change and restore"),
            }),
        };
        for path in [first, inverse] {
            if let Some(entry) = commands.get_mut(path) {
                entry.exercise = match &result {
                    Ok(()) => CommandExercise::ProbedMutation { assertions: 1 },
                    Err(failure) => CommandExercise::Failed(failure.clone()),
                };
            }
        }
    }
}

/// Exercise the opposite state on an audit-owned row, then restore it. This
/// covers enable/disable menus even when fixtures deliberately start disabled.
pub(super) async fn probe_reversible_toggles(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
) {
    let discovered = commands
        .values()
        .filter(|entry| entry.origin == CommandOrigin::Discovered)
        .map(|entry| entry.command.clone())
        .collect::<BTreeSet<_>>();
    for entry in commands.values_mut().filter(|entry| {
        entry.origin == CommandOrigin::Discovered
            && entry.bootstrap_calls == 0
            && matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
            )
    }) {
        let Some((menu, leaf)) = entry.command.rsplit_once('/') else {
            continue;
        };
        let (original, changed, inverse) = match leaf {
            "enable" => ("true", "false", format!("{menu}/disable")),
            "disable" => ("false", "true", format!("{menu}/enable")),
            _ => continue,
        };
        if !discovered.contains(&inverse) {
            continue;
        }
        let Some(id) = samples.get(menu).and_then(|sample| {
            sample.fixture_rows.iter().find_map(|row| {
                (row.get("disabled").is_some_and(|value| value == original)
                    && row.get("dynamic").is_none_or(|value| value != "true"))
                .then(|| row.get(".id"))
                .flatten()
                .cloned()
            })
        }) else {
            continue;
        };
        let attributes = [("numbers", Some(id.as_str()))];
        if let Err(failure) = probe.call(&entry.command, &attributes).await {
            entry.exercise = CommandExercise::Failed(failure);
            continue;
        }
        let print = format!("{menu}/print");
        let changed_rows = probe.call(&print, &[]).await;
        // Restore even when the first read fails; the guest must not keep the
        // temporary state for later probes.
        let restored = probe.call(&inverse, &attributes).await;
        let restored_rows = probe.call(&print, &[]).await;
        let result = match (changed_rows, restored, restored_rows) {
            (Ok(changed_rows), Ok(_), Ok(restored_rows))
                if row_has_disabled(&changed_rows, &id, changed) && row_has_disabled(&restored_rows, &id, original) =>
            {
                Ok(())
            }
            (_, Err(failure), _) | (Err(failure), _, _) | (_, _, Err(failure)) => Err(failure),
            _ => Err(CommandFailure {
                command: entry.command.clone(),
                kind: CommandFailureKind::ValueMismatch,
                message: format!("{print}: temporary {changed} state or restored {original} state did not match"),
            }),
        };
        entry.exercise = match result {
            Ok(()) => CommandExercise::ProbedMutation { assertions: 2 },
            Err(failure) => CommandExercise::Failed(failure),
        };
    }
}

/// Find the same audit-owned row after a reversible state change.
pub(super) fn row_has_disabled(rows: &[Row], id: &str, disabled: &str) -> bool {
    rows.iter().any(|row| {
        row.get(".id").is_some_and(|value| value == id) && row.get("disabled").is_some_and(|value| value == disabled)
    })
}
