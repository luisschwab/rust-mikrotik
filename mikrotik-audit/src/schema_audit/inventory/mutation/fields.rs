// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixture field changes, removal and restoration.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_common::redaction::is_sensitive_key;
use mikrotik_common::row::Row;

use super::super::ArgumentProbeFailure;
use super::super::CommandCoverage;
use super::super::CommandExercise;
use super::super::CommandFailure;
use super::super::CommandFailureKind;
use super::super::CommandOrigin;
use super::super::FixtureRequirement;
use super::super::PrintSample;
use super::super::Probe;

/// Reapply each printed writable field on an audit-owned row, then read it back.
/// This tests field-specific API arguments beyond one successful `set` call.
pub(super) async fn probe_fixture_set_fields(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
) {
    for entry in commands
        .values_mut()
        .filter(|entry| entry.origin != CommandOrigin::Fixture && entry.command.ends_with("/set"))
    {
        let Some(menu) = entry.command.strip_suffix("/set") else {
            continue;
        };
        let Some(sample) = samples.get(menu) else {
            continue;
        };
        let fields = fixture_set_fields(entry, sample);
        let print = format!("{menu}/print");
        let mut assertions = 0;
        for (id, field, value) in fields {
            let set = probe
                .call(&entry.command, &[("numbers", Some(&id)), (&field, Some(&value))])
                .await;
            let result = match set {
                Ok(_) => match probe.call(&print, &[]).await {
                    Ok(rows) if fixture_field_restored(&rows, &id, &field, &value) => Ok(()),
                    Ok(_) => Err(CommandFailureKind::ValueMismatch),
                    Err(error) => Err(error.kind),
                },
                Err(error) => Err(error.kind),
            };
            match result {
                Ok(()) => {
                    entry.verified_arguments.insert(field);
                    assertions += 1;
                }
                Err(kind) => entry
                    .argument_failures
                    .push(ArgumentProbeFailure { argument: field, kind }),
            }
        }
        record_set_assertions(entry, assertions);
    }
}

/// Exercise settings rows that have no item ID and therefore need no selector.
pub(super) async fn probe_singleton_set_fields(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
) {
    for entry in commands
        .values_mut()
        .filter(|entry| entry.origin != CommandOrigin::Fixture && entry.command.ends_with("/set"))
    {
        let Some(menu) = entry.command.strip_suffix("/set") else {
            continue;
        };
        let Some(row) = samples.get(menu).and_then(|sample| sample.singleton_row.as_ref()) else {
            continue;
        };
        let fields = entry
            .arguments
            .iter()
            .filter(|field| !entry.verified_arguments.contains(*field))
            .filter(|field| !field.starts_with('.') && !is_sensitive_key(field))
            .filter(|field| !(entry.command.starts_with("/snmp/community/") && *field == "name"))
            .filter_map(|field| row.get(field).map(|value| (field.clone(), value.clone())))
            .collect::<Vec<_>>();
        let print = format!("{menu}/print");
        let mut assertions = 0;
        for (field, value) in fields {
            let set = probe.call(&entry.command, &[(&field, Some(&value))]).await;
            let result = match set {
                Ok(_) => match probe.call(&print, &[]).await {
                    Ok(rows) if rows.iter().any(|row| row.get(&field) == Some(&value)) => Ok(()),
                    Ok(_) => Err(CommandFailureKind::ValueMismatch),
                    Err(error) => Err(error.kind),
                },
                Err(error) => Err(error.kind),
            };
            match result {
                Ok(()) => {
                    entry.verified_arguments.insert(field);
                    assertions += 1;
                }
                Err(kind) => entry
                    .argument_failures
                    .push(ArgumentProbeFailure { argument: field, kind }),
            }
        }
        record_set_assertions(entry, assertions);
    }
}

/// Preserve the command's prior evidence while adding verified field probes.
pub(super) fn record_set_assertions(entry: &mut CommandCoverage, assertions: usize) {
    match &mut entry.exercise {
        CommandExercise::NeedsFixture(_) | CommandExercise::Failed(_) if assertions > 0 => {
            entry.exercise = CommandExercise::ProbedMutation { assertions };
        }
        CommandExercise::ProbedMutation { assertions: prior } => *prior += assertions,
        _ => {}
    }
}

/// Select only values present on audit-owned rows and advertised by `set`.
pub(super) fn fixture_set_fields(entry: &CommandCoverage, sample: &PrintSample) -> Vec<(String, String, String)> {
    entry
        .arguments
        .iter()
        .filter(|field| !entry.verified_arguments.contains(*field))
        .filter(|field| !field.starts_with('.') && !is_sensitive_key(field))
        .filter(|field| !(entry.command.starts_with("/snmp/community/") && *field == "name"))
        .filter_map(|field| {
            sample.fixture_rows.iter().find_map(|row| {
                let id = row.get(".id")?;
                let value = row.get(field).filter(|value| !value.is_empty())?;
                Some((id.clone(), field.clone(), value.clone()))
            })
        })
        .collect()
}

/// Clear and restore a fixture property to exercise `unset` without leaving a
/// changed row for subsequent inventory checks. Only metadata-discovered
/// commands are eligible; v6 candidate paths do not prove command presence.
pub(super) async fn probe_fixture_unsets(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
) {
    let paths = commands
        .values()
        .filter(|entry| {
            entry.origin == CommandOrigin::Discovered
                && entry.bootstrap_calls == 0
                && entry.command.ends_with("/unset")
                && entry.arguments.contains("value-name")
                && matches!(
                    entry.exercise,
                    CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
                )
        })
        .map(|entry| entry.command.clone())
        .collect::<Vec<_>>();
    for path in paths {
        let Some(menu) = path.strip_suffix("/unset") else {
            continue;
        };
        if !commands.contains_key(&format!("{menu}/set")) {
            continue;
        }
        let mut allowed = commands[&path].unsettable_properties.clone();
        if allowed.is_empty() {
            let syntax_path = format!("{},unset,value-name", menu.trim_start_matches('/').replace('/', ","));
            let Ok(syntax) = probe
                .call(
                    "/console/inspect",
                    &[("request", Some("syntax")), ("path", Some(&syntax_path))],
                )
                .await
            else {
                continue;
            };
            allowed = unsettable_properties(&syntax);
        }
        let Some((id, field, original)) = samples.get(menu).and_then(|sample| {
            unset_fixture_field(menu, sample, &allowed, &commands[&format!("{menu}/set")].arguments)
        }) else {
            continue;
        };
        let print = format!("{menu}/print");
        let set = format!("{menu}/set");
        let unset = probe
            .call(&path, &[("numbers", Some(id)), ("value-name", Some(field))])
            .await;
        let cleared = if unset.is_ok() {
            Some(probe.call(&print, &[]).await)
        } else {
            None
        };
        // Restore even when the cleared-state print fails. The guest is disposable,
        // but later probes should still see the same fixture state.
        let restored = if unset.is_ok() {
            Some(
                probe
                    .call(&set, &[("numbers", Some(id)), (field, Some(original))])
                    .await,
            )
        } else {
            None
        };
        let final_rows = if restored.as_ref().is_some_and(Result::is_ok) {
            Some(probe.call(&print, &[]).await)
        } else {
            None
        };
        let exercise = match (unset, cleared, restored, final_rows) {
            (Err(failure), _, _, _) => CommandExercise::Failed(failure),
            (_, Some(Err(failure)), _, _) | (_, _, Some(Err(failure)), _) | (_, _, _, Some(Err(failure))) => {
                CommandExercise::Failed(failure)
            }
            (Ok(_), Some(Ok(cleared)), Some(Ok(_)), Some(Ok(restored)))
                if fixture_field_changed(&cleared, id, field, original)
                    && fixture_field_restored(&restored, id, field, original) =>
            {
                CommandExercise::ProbedMutation { assertions: 2 }
            }
            _ => CommandExercise::Failed(CommandFailure {
                command: path.clone(),
                kind: CommandFailureKind::ValueMismatch,
                message: format!("{print}: fixture {field} did not clear and restore"),
            }),
        };
        if let Some(entry) = commands.get_mut(&path) {
            entry.exercise = exercise;
        }
    }
}

/// Long grammar alternatives are abbreviated in definitions, so include the
/// named explanations as well as exact alternatives from short definitions.
pub(super) fn unsettable_properties(syntax: &[Row]) -> BTreeSet<String> {
    let mut properties = BTreeSet::new();
    for row in syntax {
        if row.get("symbol-type").is_some_and(|value| value == "explanation") {
            if let Some(symbol) = row.get("symbol") {
                properties.insert(symbol.clone());
            }
        } else if row.get("symbol-type").is_some_and(|value| value == "definition")
            && let Some(text) = row.get("text")
        {
            properties.extend(
                text.split('|')
                    .map(str::trim)
                    .filter(|part| *part != "...")
                    .map(str::to_owned),
            );
        }
    }
    properties
}

/// Prefer optional fields whose reset is safe on an audit-owned row. Require
/// `set` metadata for the field so its exact printed value can be reapplied.
pub(super) fn unset_fixture_field<'a>(
    menu: &str,
    sample: &'a PrintSample,
    allowed: &BTreeSet<String>,
    set_arguments: &BTreeSet<String>,
) -> Option<(&'a str, &'static str, &'a str)> {
    const FIELDS: &[&str] = &[
        "comment",
        "keepalive",
        "dst-port",
        "src-address",
        "dst-address",
        "check-gateway",
        "dns-server",
        "local-address",
        "interval",
        "dscp",
        "connection-state",
        "src-address-list",
        "protocol",
    ];
    // These CAPsMAN profiles are audit-owned and have no radio attached on CHR.
    // A clear/readback/restore cycle can therefore verify their optional
    // fields without changing a live wireless service.
    let cap_fields: &[&str] = match menu {
        "/caps-man/channel" => &["frequency"],
        "/caps-man/configuration" => &["channel"],
        "/caps-man/datapath" => &["bridge"],
        _ => &[],
    };
    for row in &sample.fixture_rows {
        let id = row.get(".id")?;
        for &field in FIELDS.iter().chain(cap_fields.iter()) {
            if allowed.contains(field)
                && set_arguments.contains(field)
                && let Some(value) = row.get(field).filter(|value| !value.is_empty())
            {
                return Some((id, field, value));
            }
        }
    }
    None
}

/// Confirm the selected field changed after `unset`, whether omitted or reset.
pub(super) fn fixture_field_changed(rows: &[Row], id: &str, field: &str, original: &str) -> bool {
    rows.iter().any(|row| {
        row.get(".id").is_some_and(|value| value == id) && row.get(field).is_none_or(|value| value != original)
    })
}

/// Confirm `set` restored the exact original wire value on the same row.
pub(super) fn fixture_field_restored(rows: &[Row], id: &str, field: &str, original: &str) -> bool {
    rows.iter().any(|row| {
        row.get(".id").is_some_and(|value| value == id) && row.get(field).is_some_and(|value| value == original)
    })
}
