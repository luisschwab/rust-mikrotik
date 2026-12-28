// SPDX-License-Identifier: MIT OR Apache-2.0

//! Audit reports, observations and field baselines.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use serde::Deserialize;
use serde::Serialize;

use super::SCHEMA_BASELINE_FORMAT;
use super::SchemaCoverageFailure;
use super::inventory::CommandExercise;
use super::inventory::CommandInventory;
use super::inventory::DiscoveryStatus;
use super::replay::registry;

/// Field evidence for one `RouterOS` version, command, and Rust model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaObservation {
    /// `RouterOS` version that returned these fields.
    pub router_os_version: String,
    /// Exact `RouterOS` command returning the observed rows.
    pub command: String,
    /// Fully qualified Rust response-model name.
    #[serde(
        deserialize_with = "crate::schema_audit::model_paths::required",
        serialize_with = "crate::schema_audit::model_paths::write_required"
    )]
    pub model: String,
    /// Union of fields present in successful raw rows.
    pub observed_fields: BTreeSet<String>,
    /// Fields present in raw rows but not consumed by the model.
    pub ignored_fields: BTreeSet<String>,
    /// Wire names declared by the model's Serde deserializer, including aliases.
    pub modeled_fields: BTreeSet<String>,
}

/// Deterministically ordered observations from one or more schema-audit targets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaAuditReport {
    /// Observations sorted by version, command, and model.
    pub observations: Vec<SchemaObservation>,
    /// Typed decoding failures sorted by version, command, model, and row.
    pub decode_failures: Vec<SchemaDecodeFailure>,
    /// Configured, modeled endpoints that yielded no row evidence.
    #[serde(default)]
    pub coverage_failures: Vec<SchemaCoverageFailure>,
    /// Optional console discovery and raw read coverage for each guest.
    pub inventories: Vec<CommandInventory>,
    /// Guest startup, bootstrap or required-collection failures, without losing other guests' evidence.
    pub target_failures: Vec<SchemaTargetFailure>,
}

/// A guest that could not complete its schema audit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SchemaTargetFailure {
    /// Version requested by the manifest.
    pub router_os_version: String,
    /// Router identity from the manifest.
    pub router: String,
    /// Failure context, including the exact command when available.
    pub message: String,
}

impl SchemaAuditReport {
    /// Merge another report, unioning fields for matching version/command/model entries.
    pub fn merge(&mut self, other: Self) {
        let mut merged = self
            .observations
            .drain(..)
            .map(|observation| (observation.key(), observation))
            .collect::<BTreeMap<_, _>>();
        for observation in other.observations {
            let key = observation.key();
            let entry = merged.entry(key).or_insert_with(|| SchemaObservation {
                router_os_version: observation.router_os_version.clone(),
                command: observation.command.clone(),
                model: observation.model.clone(),
                observed_fields: BTreeSet::new(),
                ignored_fields: BTreeSet::new(),
                modeled_fields: BTreeSet::new(),
            });
            entry.observed_fields.extend(observation.observed_fields);
            entry.ignored_fields.extend(observation.ignored_fields);
            entry.modeled_fields.extend(observation.modeled_fields);
        }
        self.observations = merged.into_values().collect();
        self.decode_failures.extend(other.decode_failures);
        self.decode_failures.sort();
        self.decode_failures.dedup();
        self.coverage_failures.extend(other.coverage_failures);
        self.coverage_failures.sort();
        self.coverage_failures.dedup();
        self.inventories.extend(other.inventories);
        self.inventories
            .sort_by(|a, b| (&a.router_os_version, &a.router).cmp(&(&b.router_os_version, &b.router)));
        self.target_failures.extend(other.target_failures);
        self.target_failures.sort();
        self.target_failures.dedup();
    }

    /// Return whether fields and values match the models and configured menus yielded rows.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.observations
            .iter()
            .all(|observation| observation.ignored_fields.is_empty())
            && self.decode_failures.is_empty()
            && self.coverage_failures.is_empty()
            && self.target_failures.is_empty()
            && self
                .inventories
                .iter()
                .all(|inventory| inventory.discovery != DiscoveryStatus::Incomplete)
            && self
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .all(|entry| {
                    !entry.command.ends_with("/print")
                        || entry.model.is_some()
                        || !matches!(&entry.exercise, CommandExercise::Read { rows } if *rows > 0)
                })
    }

    /// Format ignored fields grouped by `RouterOS` version, command, and model.
    #[must_use]
    pub fn format_ignored_fields(&self) -> String {
        let mut output = String::new();
        for observation in &self.observations {
            if observation.ignored_fields.is_empty() {
                continue;
            }
            output.push_str(&format!(
                "RouterOS {} | {} | {}\n",
                observation.router_os_version, observation.command, observation.model
            ));
            for field in &observation.ignored_fields {
                output.push_str(&format!("  - {field}\n"));
            }
        }
        output
    }

    /// Format ignored fields, typed decoding failures, and missing configured rows deterministically.
    #[must_use]
    pub fn format_problems(&self) -> String {
        let mut output = self.format_ignored_fields();
        for failure in &self.decode_failures {
            output.push_str(&format!(
                "RouterOS {} | {} | {} | row {}\n  - decode error: {}\n",
                failure.router_os_version, failure.command, failure.model, failure.row_index, failure.message
            ));
        }
        for failure in &self.coverage_failures {
            output.push_str(&format!(
                "RouterOS {} | {}\n  - configured endpoint has no row evidence: {:?}\n",
                failure.router_os_version, failure.command, failure.kind
            ));
        }
        for failure in &self.target_failures {
            output.push_str(&format!(
                "RouterOS {} | {}\n  - guest audit failed: {}\n",
                failure.router_os_version, failure.router, failure.message
            ));
        }
        for inventory in &self.inventories {
            if inventory.discovery == DiscoveryStatus::Incomplete {
                output.push_str(&format!(
                    "RouterOS {} | {}\n  - command discovery incomplete\n",
                    inventory.router_os_version, inventory.router
                ));
                for failure in &inventory.discovery_failures {
                    output.push_str(&format!("  - {}: {}\n", failure.command, failure.message));
                }
            }
            for entry in &inventory.commands {
                if entry.command.ends_with("/print")
                    && entry.model.is_none()
                    && matches!(&entry.exercise, CommandExercise::Read { rows } if *rows > 0)
                {
                    output.push_str(&format!(
                        "RouterOS {} | {}\n  - populated print endpoint has no typed model\n",
                        inventory.router_os_version, entry.command
                    ));
                }
            }
        }
        output
    }

    /// Convert observed-field unions into the stable baseline representation.
    #[must_use]
    pub fn field_baseline(&self) -> SchemaFieldBaseline {
        SchemaFieldBaseline {
            format: SCHEMA_BASELINE_FORMAT,
            observations: self
                .observations
                .iter()
                .map(|observation| SchemaFieldObservation {
                    router_os_version: observation.router_os_version.clone(),
                    command: observation.command.clone(),
                    model: observation.model.clone(),
                    fields: observation.observed_fields.clone(),
                })
                .collect(),
        }
    }
}

/// A raw `RouterOS` row whose known fields did not match their modeled value types.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SchemaDecodeFailure {
    /// `RouterOS` version that returned the malformed-for-model row.
    pub router_os_version: String,
    /// Exact `RouterOS` command returning the observed rows.
    pub command: String,
    /// Fully qualified Rust response-model name.
    #[serde(
        deserialize_with = "crate::schema_audit::model_paths::required",
        serialize_with = "crate::schema_audit::model_paths::write_required"
    )]
    pub model: String,
    /// Zero-based row index within the command response.
    pub row_index: usize,
    /// Deserializer error without the potentially sensitive raw row.
    pub message: String,
}

impl SchemaObservation {
    /// Return the model identifier used in persisted audit evidence.
    #[must_use]
    pub fn model_id(&self) -> &str {
        registry::persisted(&self.model)
    }

    /// Return the deterministic grouping key for this observation.
    pub(super) fn key(&self) -> (String, String, String) {
        (self.router_os_version.clone(), self.command.clone(), self.model.clone())
    }
}

/// Machine-readable baseline of fields observed from supported `RouterOS` versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaFieldBaseline {
    /// Baseline serialization format version.
    pub format: u32,
    /// Observed field unions sorted by version, command, and model.
    #[serde(with = "super::baseline")]
    pub observations: Vec<SchemaFieldObservation>,
}

impl SchemaFieldBaseline {
    /// Retain fields seen in earlier clean runs for endpoints still observed today.
    pub fn retain_prior_fields(&mut self, prior: &Self) {
        if self.format != prior.format {
            return;
        }
        let previous = prior
            .observations
            .iter()
            .map(|entry| ((&entry.router_os_version, &entry.command, &entry.model), &entry.fields))
            .collect::<BTreeMap<_, _>>();
        for entry in &mut self.observations {
            if let Some(fields) = previous.get(&(&entry.router_os_version, &entry.command, &entry.model)) {
                entry.fields.extend(fields.iter().cloned());
            }
        }
    }

    /// Accept fields already observed for the same endpoint on any cataloged version.
    ///
    /// Conditional fields can move between versions as guest state changes. A globally new field,
    /// changed endpoint/model, or changed format still requires review. Saved reports may merge
    /// independently ordered audits, so compare endpoint keys rather than vector positions.
    #[must_use]
    pub fn contains_observations(&self, observed: &Self) -> bool {
        fn key(entry: &SchemaFieldObservation) -> (&str, &str, &str) {
            (
                entry.router_os_version.as_str(),
                entry.command.as_str(),
                entry.model.as_str(),
            )
        }
        let mut allowed_fields = BTreeMap::<(&str, &str), BTreeSet<&str>>::new();
        for entry in &self.observations {
            allowed_fields
                .entry((&entry.command, &entry.model))
                .or_default()
                .extend(entry.fields.iter().map(String::as_str));
        }
        let expected_keys = self.observations.iter().map(key).collect::<BTreeSet<_>>();
        let actual_keys = observed.observations.iter().map(key).collect::<BTreeSet<_>>();
        self.format == observed.format
            && expected_keys.len() == self.observations.len()
            && actual_keys.len() == observed.observations.len()
            && expected_keys == actual_keys
            && observed.observations.iter().all(|actual| {
                actual.fields.iter().all(|field| {
                    allowed_fields
                        .get(&(actual.command.as_str(), actual.model.as_str()))
                        .is_some_and(|known| known.contains(field.as_str()))
                })
            })
    }
}

/// Baseline field union for one `RouterOS` version, command, and Rust model.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SchemaFieldObservation {
    /// `RouterOS` version that returned these fields.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub router_os_version: String,
    /// Exact `RouterOS` command returning the observed rows.
    pub command: String,
    /// Fully qualified Rust response-model name.
    #[serde(
        deserialize_with = "crate::schema_audit::model_paths::required",
        serialize_with = "crate::schema_audit::model_paths::write_required"
    )]
    pub model: String,
    /// Union of fields present in successful raw rows.
    pub fields: BTreeSet<String>,
}
