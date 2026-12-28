// SPDX-License-Identifier: MIT OR Apache-2.0

//! Derive the cross-version gate from exact native inventories.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;

use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::inventory::CommandCoverage;
use mikrotik_audit::schema_audit::inventory::CommandExercise as Exercise;
use mikrotik_audit::schema_audit::inventory::CommandOrigin;
use mikrotik_audit::schema_audit::inventory::DiscoveryStatus;
use mikrotik_audit::schema_audit::inventory::FixtureRequirement;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use serde::Serialize;

use super::CONTRACTS;
use super::Job;

/// Only positive postconditions count for state-changing commands.
fn positive(state: &Exercise) -> bool {
    matches!(
        state,
        Exercise::Read { .. }
            | Exercise::Inspected { requests: 1.. }
            | Exercise::Sampled { rows: 1.. }
            | Exercise::Bootstrap { calls: 1.. }
            | Exercise::ProbedMutation { assertions: 1.. }
            | Exercise::CheckedRejection { assertions: 1.. }
            | Exercise::CheckedNoOp { assertions: 1.. }
    )
}

/// Terminal editors and hardware-only commands have no CHR contract.
fn excluded(state: &Exercise) -> bool {
    matches!(
        state,
        Exercise::ConsoleOnly | Exercise::NeedsFixture(FixtureRequirement::Hardware)
    )
}

/// Command counts for a single release or the complete gate.
#[derive(Default, Serialize)]
pub(super) struct Counts {
    /// Positive native exercises.
    pub(super) verified: usize,
    /// Confirmed unavailable commands.
    pub(super) unavailable: usize,
    /// Pairs missing from inventories.
    pub(super) missing: usize,
    /// All unresolved pairs, including missing paths.
    pub(super) open: usize,
    /// Full software gate denominator.
    pub(super) total: usize,
}

impl Counts {
    /// Round only after summing exact pairs so releases are weighted by inventory size.
    pub(super) fn percent(&self) -> String {
        if self.total == 0 {
            return "—".into();
        }
        let hundredths = ((self.verified + self.unavailable) * 10_000 + self.total / 2) / self.total;
        format!("{}.{:02}%", hundredths / 100, hundredths % 100)
    }
}

/// Fixture requirements ordered by the shared setup needed across releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(super) enum Setup {
    /// Reset a selected row and read it back.
    RowReset,
    /// Change a singleton setting and verify restoration.
    SettingsReset,
    /// Create an owned row before invoking the command.
    PopulatedRow,
    /// Configure the dependent menus.
    Configuration,
    /// Connect a peer or generate local traffic.
    PeerOrTraffic,
    /// Drive a guest through a state transition.
    Lifecycle,
    /// Supply command-specific arguments.
    Arguments,
    /// Observe an interactive or streaming response.
    InteractiveOrStreaming,
    /// Investigate a failed native probe.
    FailedProbe,
    /// Inventory a path missing on this release.
    Missing,
    /// Add assertions to an incomplete exercise.
    Unasserted,
}

impl Setup {
    /// Group resets by selector before considering the general fixture requirement.
    fn for_entry(entry: &CommandCoverage) -> Self {
        if entry.command.ends_with("/reset") {
            return if entry.arguments.contains("numbers") {
                Self::RowReset
            } else {
                Self::SettingsReset
            };
        }
        match entry.exercise {
            Exercise::NeedsFixture(FixtureRequirement::PopulatedRow) => Self::PopulatedRow,
            Exercise::NeedsFixture(FixtureRequirement::Configuration) => Self::Configuration,
            Exercise::NeedsFixture(FixtureRequirement::PeerOrTraffic) => Self::PeerOrTraffic,
            Exercise::NeedsFixture(FixtureRequirement::Lifecycle) => Self::Lifecycle,
            Exercise::NeedsFixture(FixtureRequirement::Arguments) => Self::Arguments,
            Exercise::NeedsFixture(FixtureRequirement::InteractiveOrStreaming) => Self::InteractiveOrStreaming,
            Exercise::Failed(_) => Self::FailedProbe,
            _ => Self::Unasserted,
        }
    }
}

/// Missing wire fields and the commands that can supply evidence for this model.
#[derive(Default, Serialize)]
pub(super) struct FieldGap {
    /// Native commands that returned this model.
    pub(super) commands: BTreeSet<String>,
    /// Declared fields still unseen across all releases.
    pub(super) fields: BTreeSet<String>,
}

/// A complete inventory contributes to the denominator. Focused evidence alone never does.
#[derive(Default, Serialize)]
pub(super) struct Plan {
    /// Complete inventories.
    pub(super) inventories: usize,
    /// Catalog releases that still need discovery.
    pub(super) pending_inventories: Vec<String>,
    /// Combined counts preserve the original top-level JSON keys.
    #[serde(flatten)]
    pub(super) counts: Counts,
    /// Exact per-release counts for complete inventories.
    pub(super) by_version: BTreeMap<String, Counts>,
    /// Observed declared fields.
    pub(super) observed_fields: usize,
    /// Declared fields across observed models.
    pub(super) modeled_fields: usize,
    /// Runnable work after applying filters.
    pub(super) jobs: Vec<Job>,
    /// Exact paths and affected releases grouped by fixture requirement.
    pub(super) fixtures: BTreeMap<Setup, BTreeMap<String, BTreeSet<String>>>,
    /// Unseen fields after combining all releases and aliases for each concrete model.
    pub(super) field_gaps: BTreeMap<String, FieldGap>,
    /// All unresolved paths grouped by guest version.
    pub(super) gaps: BTreeMap<String, Vec<String>>,
}

impl Plan {
    /// Count each version and command once, including absent software paths.
    pub(super) fn build(report: &SchemaAuditReport) -> io::Result<Self> {
        let mut plan = Self::default();
        let mut versions = BTreeMap::new();
        let mut software = BTreeSet::new();
        for inventory in &report.inventories {
            let version = inventory.router_os_version.as_str();
            if versions.insert(version, inventory).is_some() || !ROUTEROS_VERSIONS.iter().any(|v| v.as_str() == version)
            {
                return Err(io::Error::other(format!("duplicate or unknown release {version}")));
            }
            for entry in &inventory.commands {
                if !excluded(&entry.exercise)
                    && (entry.origin == CommandOrigin::Discovered || positive(&entry.exercise))
                {
                    software.insert(entry.command.as_str());
                }
            }
        }
        for release in ROUTEROS_VERSIONS {
            let version = release.as_str();
            let Some(inventory) = versions.get(version) else {
                plan.pending_inventories.push(version.into());
                continue;
            };
            if !matches!(inventory.discovery, DiscoveryStatus::Complete | DiscoveryStatus::Reused)
                || !inventory.discovery_failures.is_empty()
                || inventory.commands.is_empty()
            {
                return Err(io::Error::other(format!("incomplete base inventory for {version}")));
            }
            plan.inventories += 1;
            let mut counts = Counts::default();
            let mut present = BTreeSet::new();
            let mut gaps = BTreeSet::new();
            for entry in &inventory.commands {
                let path = entry.command.as_str();
                if !present.insert(path) {
                    return Err(io::Error::other(format!("duplicate {version} {path}")));
                }
                if excluded(&entry.exercise) {
                    continue;
                }
                if positive(&entry.exercise) {
                    counts.verified += 1;
                } else if matches!(entry.exercise, Exercise::Unavailable(_)) {
                    counts.unavailable += 1;
                } else {
                    gaps.insert(path);
                    plan.fixtures
                        .entry(Setup::for_entry(entry))
                        .or_default()
                        .entry(path.into())
                        .or_default()
                        .insert(version.into());
                }
            }
            for path in software.difference(&present) {
                counts.missing += 1;
                gaps.insert(*path);
                plan.fixtures
                    .entry(Setup::Missing)
                    .or_default()
                    .entry((*path).into())
                    .or_default()
                    .insert(version.into());
            }
            for contract in CONTRACTS {
                if contract.paths.iter().any(|path| gaps.contains(path)) {
                    plan.jobs.push(Job { version, contract });
                }
            }
            counts.open = gaps.len();
            counts.total = counts.verified + counts.unavailable + counts.open;
            plan.counts.verified += counts.verified;
            plan.counts.unavailable += counts.unavailable;
            plan.counts.missing += counts.missing;
            plan.counts.open += counts.open;
            plan.counts.total += counts.total;
            plan.by_version.insert(version.into(), counts);
            plan.gaps
                .insert(version.into(), gaps.into_iter().map(String::from).collect());
        }
        if plan.counts.total == 0 {
            return Err(io::Error::other("no complete software inventories"));
        }
        plan.collect_fields(report);
        Ok(plan)
    }

    /// Union fields across releases before computing gaps for each concrete model.
    fn collect_fields(&mut self, report: &SchemaAuditReport) {
        let mut models = BTreeMap::new();
        for row in &report.observations {
            let (seen, declared) = models
                .entry(&row.model)
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
            seen.extend(row.observed_fields.iter());
            declared.extend(row.modeled_fields.iter());
        }
        for (model, (seen, declared)) in models {
            self.observed_fields += seen.intersection(&declared).count();
            self.modeled_fields += declared.len();
            let fields: BTreeSet<_> = declared.difference(&seen).copied().cloned().collect();
            if !fields.is_empty() {
                self.field_gaps.insert(
                    model.clone(),
                    FieldGap {
                        fields,
                        ..FieldGap::default()
                    },
                );
            }
        }
        for row in &report.observations {
            if let Some(gap) = self.field_gaps.get_mut(&row.model) {
                gap.commands.insert(row.command.clone());
            }
        }
    }
}

/// Keep discovery metadata and unrelated failures. Never downgrade a verified command.
fn update(old: &mut CommandCoverage, fresh: CommandCoverage) {
    if !positive(&fresh.exercise) && positive(&old.exercise) {
        return;
    }
    old.exercise = fresh.exercise;
    old.assertions = old.assertions.max(fresh.assertions);
    old.bootstrap_calls = old.bootstrap_calls.max(fresh.bootstrap_calls);
    old.argument_failures
        .retain(|f| !fresh.verified_arguments.contains(&f.argument) && !fresh.rejected_arguments.contains(&f.argument));
    old.property_failures
        .retain(|f| !fresh.verified_properties.contains(&f.property));
    old.verified_arguments.extend(fresh.verified_arguments);
    old.rejected_arguments.extend(fresh.rejected_arguments);
    old.arguments.extend(fresh.arguments);
    old.readable_properties.extend(fresh.readable_properties);
    old.unsettable_properties.extend(fresh.unsettable_properties);
    old.returned_properties.extend(fresh.returned_properties);
    old.verified_properties.extend(fresh.verified_properties);
}

/// Fold one validated owned contract into its exact release without appending a second inventory.
pub(super) fn merge(base: &mut SchemaAuditReport, mut fresh: SchemaAuditReport) -> io::Result<()> {
    let [inventory] = fresh.inventories.as_slice() else {
        return Err(io::Error::other("expected one guest"));
    };
    let target = base
        .inventories
        .iter_mut()
        .find(|i| i.router_os_version == inventory.router_os_version)
        .ok_or_else(|| io::Error::other("missing base inventory"))?;
    for entry in fresh.inventories.remove(0).commands {
        if let Some(old) = target.commands.iter_mut().find(|old| old.command == entry.command) {
            update(old, entry);
        } else {
            target.commands.push(entry);
        }
    }
    target.commands.sort_by(|a, b| a.command.cmp(&b.command));
    base.merge(fresh);
    Ok(())
}
