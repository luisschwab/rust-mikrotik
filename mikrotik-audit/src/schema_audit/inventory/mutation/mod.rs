// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercise idempotent mutations only on rows seeded by the CHR audit.

mod toggles;
use toggles::probe_builtin_service_port_toggles;
use toggles::probe_builtin_service_ports;
use toggles::probe_reversible_toggles;

mod fields;
use fields::fixture_field_restored;
use fields::probe_fixture_set_fields;
use fields::probe_fixture_unsets;
use fields::probe_singleton_set_fields;

mod ordering;
use ordering::probe_fixture_moves;

mod reset;
pub(super) use reset::probe_fixture_resets;

mod removal;
pub(super) use removal::probe_fixture_removals;
use removal::removable_fixture_id;

mod comments;
use std::collections::BTreeMap;

use comments::initial_mutation_failure;
pub(super) use comments::probe_fixture_mutation;
use mikrotik_common::row::Row;

use super::CommandCoverage;
use super::CommandExercise;
use super::CommandFailureKind;
use super::CommandOrigin;
use super::FixtureRequirement;
use super::PrintSample;
use super::Probe;

/// A mutation uses current wire values so it cannot change a fixture's state.
struct MutationPlan {
    /// The exact command attributes, supplied from the printed fixture row.
    attributes: Vec<(&'static str, String)>,
    /// The fixture row ID used to check a postcondition.
    id: String,
    /// One field that must still have the same value after the no-op call.
    expected: ExpectedField,
}

/// The value a no-op mutation must leave on its fixture row.
enum ExpectedField {
    /// An existing value must remain byte-for-byte equal.
    Equal(&'static str, String),
    /// A counter reset must leave at least one printed counter at zero.
    CountersZero(Vec<&'static str>),
}

impl ExpectedField {
    /// Check a printed row without serializing its values into the report.
    fn matches(&self, row: &Row) -> bool {
        match self {
            Self::Equal(field, expected) => row.get(*field) == Some(expected),
            Self::CountersZero(fields) => fields
                .iter()
                .all(|field| row.get(*field).is_some_and(|value| value == "0")),
        }
    }
}

/// Cleanup permitted after probing the configured rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cleanup {
    /// Keep the configured rows available for later probes.
    Preserve,
    /// Leave resets open for a separate guest while checking removals.
    Remove,
    /// Exercise resets before removing the configured rows.
    ResetAndRemove,
}

impl Cleanup {
    /// On these releases the shared reset sequence can leave the API unreachable
    /// before removal and lifecycle checks. A standalone reset needs its own guest.
    pub(super) fn for_release(version: &str) -> Self {
        match version {
            "7.24.7" | "7.24.8" | "7.25.2" | "7.25.3" => Self::Remove,
            _ => Self::ResetAndRemove,
        }
    }
}

/// Exercise fixture mutations after all finite and streaming reads.
pub(super) async fn probe_mutations(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &BTreeMap<String, PrintSample>,
    cleanup: Cleanup,
) {
    for entry in commands.values_mut().filter(|entry| {
        entry.bootstrap_calls == 0
            && matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
            )
    }) {
        probe_fixture_mutation(probe, entry, samples).await;
    }
    probe_reversible_toggles(probe, commands, samples).await;
    probe_fixture_set_fields(probe, commands, samples).await;
    probe_fixture_moves(probe, commands, samples).await;
    probe_fixture_unsets(probe, commands, samples).await;
    probe_singleton_set_fields(probe, commands, samples).await;
    probe_builtin_service_ports(probe, commands).await;
    probe_builtin_service_port_toggles(probe, commands).await;
    if cleanup == Cleanup::ResetAndRemove {
        probe_fixture_resets(probe, commands, samples).await;
    }
    if cleanup != Cleanup::Preserve {
        probe_fixture_removals(probe, commands, samples).await;
    }
    probe_candidate_item_availability(probe, commands).await;
}

/// Check whether unseeded row-mutation candidates exist in the binary API. The
/// selector does not name any audit row; only an explicit unsupported-command
/// response changes coverage. Other replies still need a real fixture.
async fn probe_candidate_item_availability(probe: &mut Probe<'_>, commands: &mut BTreeMap<String, CommandCoverage>) {
    for path in candidate_item_mutation_paths(commands) {
        let Err(failure) = probe.call(&path, &[("numbers", Some("*FFFFFFFF"))]).await else {
            continue;
        };
        if failure.kind == CommandFailureKind::Unsupported
            && let Some(entry) = commands.get_mut(&path)
        {
            entry.exercise = CommandExercise::Unavailable(failure);
        }
    }
}

/// Limit availability probes to unresolved candidate mutations with an item
/// selector, so they cannot act on an existing fixture or an entire menu.
fn candidate_item_mutation_paths(commands: &BTreeMap<String, CommandCoverage>) -> Vec<String> {
    commands
        .values()
        .filter(|entry| {
            entry.origin == CommandOrigin::Candidate
                && matches!(
                    entry.command.rsplit('/').next(),
                    Some(
                        "reset"
                            | "remove"
                            | "set"
                            | "disable"
                            | "enable"
                            | "comment"
                            | "unset"
                            | "move"
                            | "reset-counters"
                    )
                )
                && entry.arguments.contains("numbers")
                && entry.bootstrap_calls == 0
                && matches!(
                    entry.exercise,
                    CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
                )
        })
        .map(|entry| entry.command.clone())
        .collect()
}

/// Keep real user/default rows out of generic mutation probes.
pub(super) fn is_fixture_row(row: &Row) -> bool {
    let marked = |field: &str| {
        row.get(field).is_some_and(|value| {
            value.starts_with("audit") || value.starts_with("AUDIT") || value.ends_with(".audit.invalid")
        })
    };
    row.contains_key(".id")
        && (["comment", "name"].into_iter().any(marked)
            || (row.get("dynamic").is_none_or(|value| value != "true")
                && ["bridge", "prefix", "service-name"].into_iter().any(marked)))
}

/// Return no plan if the command has no current fixture value to reapply.
fn plan(entry: &CommandCoverage, leaf: &str, sample: &PrintSample) -> Option<MutationPlan> {
    let row = match leaf {
        "comment" => sample.fixture_rows.iter().find(|row| row.contains_key("comment")),
        "set" => sample.fixture_rows.iter().find(|row| {
            (row.contains_key("comment") && (entry.arguments.is_empty() || entry.arguments.contains("comment")))
                || (row.contains_key("name")
                    && (entry.arguments.contains("name")
                        || (entry.arguments.is_empty() && entry.command != "/file/set")))
        }),
        "enable" => sample
            .fixture_rows
            .iter()
            .find(|row| row.get("disabled").is_some_and(|value| value == "false")),
        "disable" => sample
            .fixture_rows
            .iter()
            .find(|row| row.get("disabled").is_some_and(|value| value == "true")),
        "reset-counters" | "reset-counters-all" => sample.fixture_rows.first(),
        _ => None,
    }?;
    let id = row.get(".id")?.clone();
    let mut attributes = Vec::new();
    let expected = match leaf {
        "comment" => {
            let comment = row.get("comment")?.clone();
            attributes.push(("comment", comment.clone()));
            Some(ExpectedField::Equal("comment", comment))
        }
        "set" => {
            let field =
                if row.contains_key("comment") && (entry.arguments.is_empty() || entry.arguments.contains("comment")) {
                    "comment"
                } else {
                    "name"
                };
            let value = row.get(field)?.clone();
            attributes.push((field, value.clone()));
            Some(ExpectedField::Equal(field, value))
        }
        "enable" => Some(ExpectedField::Equal("disabled", "false".to_owned())),
        "disable" => Some(ExpectedField::Equal("disabled", "true".to_owned())),
        "reset-counters" if global_counter_reset(&entry.command) => row
            .get("disabled")
            .map(|value| ExpectedField::Equal("disabled", value.clone())),
        "reset-counters" | "reset-counters-all" => {
            let counters = ["bytes", "packets"]
                .into_iter()
                .filter(|field| row.contains_key(*field))
                .collect::<Vec<_>>();
            if counters.is_empty() || entry.command.starts_with("/queue/simple/") {
                // Some menus omit counters, while an active simple queue can
                // increment again before print completes. Verify that the
                // reset command completed and retained its audit-owned row.
                ["name", "comment", "disabled"]
                    .into_iter()
                    .find_map(|field| row.get(field).map(|value| ExpectedField::Equal(field, value.clone())))
            } else {
                Some(ExpectedField::CountersZero(counters))
            }
        }
        _ => return None,
    };
    // An accepted call without a readable postcondition cannot prove the mutation.
    let expected = expected?;
    if leaf != "reset-counters-all" && !global_counter_reset(&entry.command) {
        attributes.push(("numbers", id.clone()));
    }
    Some(MutationPlan {
        attributes,
        id,
        expected,
    })
}

/// These menu-wide counter resets reject the row selector accepted elsewhere.
fn global_counter_reset(command: &str) -> bool {
    matches!(
        command,
        "/ip/dhcp-relay/reset-counters" | "/ipv6/dhcp-relay/reset-counters" | "/radius/reset-counters"
    )
}

#[cfg(test)]
mod tests;
