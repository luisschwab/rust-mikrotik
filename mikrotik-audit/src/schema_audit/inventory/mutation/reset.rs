// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixture resets and postcondition checks.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_common::redaction::is_sensitive_key;
use mikrotik_common::row::Row;

use super::super::CommandCoverage;
use super::super::CommandExercise;
use super::super::CommandFailureKind;
use super::super::FixtureRequirement;
use super::super::PrintSample;
use super::super::Probe;
use super::initial_mutation_failure;
use super::removable_fixture_id;

/// Exercise row resets only after all other probes have finished. `RouterOS`
/// can rename or remove a row while resetting it, so a fresh print selects
/// the current audit-owned ID and another print records that outcome.
pub(in crate::schema_audit::inventory) async fn probe_fixture_resets(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
) {
    let mut paths = commands
        .values()
        .filter(|entry| {
            entry.bootstrap_calls == 0
                && entry.command.ends_with("/reset")
                // The ND proxy loses its interface before verified removal;
                // IPsec identity reset needs a secret absent from `print`.
                && !matches!(
                    entry.command.as_str(),
                    "/ipv6/nd/proxy/reset" | "/ip/ipsec/identity/reset"
                )
                && entry.arguments.contains("numbers")
                && matches!(
                    entry.exercise,
                    CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
                )
        })
        .map(|entry| entry.command.clone())
        .collect::<Vec<_>>();
    // Child rows often depend on a parent interface, certificate, or profile.
    paths.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| a.cmp(b))
    });
    for path in paths {
        let Some(menu) = path.strip_suffix("/reset") else {
            continue;
        };
        // An aggregate interface row is also present in its specific menu.
        if menu == "/interface" || samples.get(menu).and_then(removable_fixture_id).is_none() {
            continue;
        }
        let print = format!("{menu}/print");
        let Ok(before) = probe.call(&print, &[]).await else {
            continue;
        };
        let sample = PrintSample::from_menu_rows(menu, &before);
        let Some(id) = removable_fixture_id(&sample).cloned() else {
            continue;
        };
        let Some(before_row) = before.iter().find(|row| row.get(".id") == Some(&id)) else {
            continue;
        };
        let Some(entry) = commands.get_mut(&path) else {
            continue;
        };
        let selector = id.as_str();
        let result = probe.call(&path, &[("numbers", Some(selector))]).await;
        if let Err(failure) = result {
            if failure.kind != CommandFailureKind::Trap {
                entry.exercise = initial_mutation_failure(failure);
                continue;
            }
            // A bare reset can clear required fields (name, address, code,
            // etc.) and be rejected. Reapply only printable, nonsecret values
            // advertised as reset arguments on this release.
            let preserved = reset_preserved_attributes(entry, before_row, selector);
            if preserved.len() == 1 {
                entry.exercise = CommandExercise::Failed(failure);
                continue;
            }
            if let Err(failure) = probe.call(&path, &preserved).await {
                entry.exercise = initial_mutation_failure(failure);
                continue;
            }
        }
        entry.exercise = match probe.call(&print, &[]).await {
            Ok(after) => {
                entry.verified_arguments.insert("numbers".to_owned());
                let changed = reset_changed_row(before_row, &after, &id, &entry.arguments);
                CommandExercise::ProbedMutation {
                    assertions: usize::from(changed),
                }
            }
            Err(failure) => CommandExercise::Failed(failure),
        };
    }
}

/// Build a no-secret fallback for reset commands that reject clearing a
/// required field. The ordinary single-selector call still runs first.
pub(super) fn reset_preserved_attributes<'a>(
    entry: &CommandCoverage,
    before: &'a Row,
    id: &'a str,
) -> Vec<(&'a str, Option<&'a str>)> {
    let mut attributes = vec![("numbers", Some(id))];
    attributes.extend(before.iter().filter_map(|(field, value)| {
        (entry.arguments.contains(field)
            // On 7.21.4 these three resets preserve the existing name when
            // omitted, but supplying that same name traps with "no such item".
            && !(field == "name"
                && matches!(
                    entry.command.as_str(),
                    "/interface/ovpn-client/reset" | "/interface/pppoe-client/reset" | "/interface/vpls/reset"
                ))
            && !field.starts_with('.')
            && !matches!(
                field.as_str(),
                "running" | "dynamic" | "invalid" | "active" | "bytes" | "packets"
            )
            && !is_sensitive_key(field)
            && !value.is_empty())
        .then_some((field.as_str(), Some(value.as_str())))
    }));
    attributes
}

/// A changed or removed fixture row gives a stronger reset postcondition than
/// command acceptance alone; an unchanged default row still records the call.
pub(super) fn reset_changed_row(before: &Row, after: &[Row], id: &str, resettable_fields: &BTreeSet<String>) -> bool {
    let Some(after_row) = after
        .iter()
        .find(|row| row.get(".id").is_some_and(|row_id| row_id == id))
    else {
        return true;
    };
    resettable_fields
        .iter()
        .filter(|field| field.as_str() != "numbers")
        .any(|field| before.get(field) != after_row.get(field))
}
