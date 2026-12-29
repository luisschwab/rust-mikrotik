// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retire historical field mismatches using exact, strictly passing native capture shapes.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use serde::Serialize;

use super::ReplayReport;
use crate::schema_audit::SchemaAuditReport;

/// Field-name-only ledger entry; original values and execution claims are excluded.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ReconciledFields {
    /// Exact release that originally returned the fields.
    pub router_os_version: String,
    /// Exact response command.
    pub command: String,
    /// Concrete model that consumed the fields during strict replay.
    pub model: String,
    /// Previously ignored fields now consumed in passing captured rows.
    pub fields: BTreeSet<String>,
}

/// Refresh only field metadata using passing captures of the same version, command, and model.
///
/// An ignored field retires only when it appears in a passing captured row and
/// in the current decoder's declarations. Failed rows, another version's
/// evidence, and fields absent from a projection cannot retire mismatches.
/// Redacted values may establish field names but never their native grammar.
/// Execution states, assertions, argument failures, decoding failures, and
/// target failures remain unchanged, even if every replay row passes.
#[must_use]
pub fn reconcile_fields(report: &mut SchemaAuditReport, replay: &ReplayReport) -> Vec<ReconciledFields> {
    let proofs: BTreeMap<_, _> = replay.observations.iter().map(|proof| (proof.key(), proof)).collect();
    let mut ledger = Vec::new();
    for observation in &mut report.observations {
        let Some(proof) = proofs.get(&observation.key()) else {
            continue;
        };
        let consumed: BTreeSet<_> = proof
            .observed_fields
            .intersection(&proof.modeled_fields)
            .cloned()
            .collect();
        let retired: BTreeSet<_> = observation.ignored_fields.intersection(&consumed).cloned().collect();
        observation.ignored_fields.retain(|field| !consumed.contains(field));
        observation.modeled_fields.clone_from(&proof.modeled_fields);
        observation
            .observed_fields
            .extend(proof.observed_fields.iter().cloned());
        if !retired.is_empty() {
            ledger.push(ReconciledFields {
                router_os_version: observation.router_os_version.clone(),
                command: observation.command.clone(),
                model: observation.model.clone(),
                fields: retired,
            });
        }
    }
    for inventory in &mut report.inventories {
        for command in &mut inventory.commands {
            let Some(model) = &command.model else {
                continue;
            };
            let key = (
                inventory.router_os_version.clone(),
                command.command.clone(),
                model.clone(),
            );
            let Some(proof) = proofs.get(&key) else {
                continue;
            };
            command.modeled_fields.clone_from(&proof.modeled_fields);
            command.observed_fields.extend(proof.observed_fields.iter().cloned());
            command.unobserved_model_fields = command
                .modeled_fields
                .difference(&command.observed_fields)
                .cloned()
                .collect();
        }
    }
    ledger
}

#[cfg(test)]
mod tests {
    use core::slice::from_ref;

    use mikrotik_common::row::Row;

    use super::*;
    use crate::schema_audit::SchemaTargetFailure;
    use crate::schema_audit::inventory::CommandExercise;
    use crate::schema_audit::inventory::CommandInventory;
    use crate::schema_audit::inventory::CommandOrigin;
    use crate::schema_audit::inventory::DiscoveryStatus;
    use crate::schema_audit::inventory::empty_coverage;
    use crate::schema_audit::replay::ResponseCapture;
    use crate::schema_audit::replay::replay;

    #[test]
    fn reconciliation_requires_consumed_fields_and_preserves_execution_and_failures() {
        let capture = ResponseCapture {
            router_os_version: "7.24.5".into(),
            command: "/ip/dhcp-client/print".into(),
            fixture: "owned-test".into(),
            model: String::new(),
            projection: Some(BTreeSet::from(["caps-managers".into()])),
            synthetic_fields: BTreeSet::new(),
            row: Row::from([("caps-managers".into(), "192.0.2.1".into())]),
        };
        let passing = replay(from_ref(&capture));
        let mut observation = passing.observations[0].clone();
        observation.modeled_fields.clear();
        assert!(passing.observations[0].modeled_fields.contains("status"));
        observation.ignored_fields = BTreeSet::from(["caps-managers".into(), "status".into()]);
        let mut other_version = observation.clone();
        other_version.router_os_version = "7.20.7".into();
        let mut other_model = observation.clone();
        other_model.model = "different::Model".into();
        let mut other_command = observation.clone();
        other_command.command = "/different/print".into();
        let mut command = empty_coverage(capture.command.clone(), CommandOrigin::Discovered);
        command.model = Some(observation.model.clone());
        let original_command = command.clone();
        let mut report = SchemaAuditReport {
            observations: vec![
                observation,
                other_version.clone(),
                other_model.clone(),
                other_command.clone(),
            ],
            inventories: vec![CommandInventory {
                router: "owned".into(),
                router_os_version: capture.router_os_version.clone(),
                discovery: DiscoveryStatus::Complete,
                discovery_failures: Vec::new(),
                commands: vec![command],
            }],
            target_failures: vec![SchemaTargetFailure {
                router: "owned".into(),
                router_os_version: capture.router_os_version.clone(),
                message: "original fixture failure".into(),
            }],
            ..SchemaAuditReport::default()
        };
        let original_failures = report.target_failures.clone();
        let ledger = reconcile_fields(&mut report, &passing);
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].fields, BTreeSet::from(["caps-managers".into()]));
        assert_eq!(report.observations[0].ignored_fields, BTreeSet::from(["status".into()]));
        assert_eq!(report.observations[1], other_version);
        assert_eq!(report.observations[2], other_model);
        assert_eq!(report.observations[3], other_command);
        assert_eq!(report.target_failures, original_failures);
        let updated = &report.inventories[0].commands[0];
        assert!(matches!(updated.exercise, CommandExercise::NeedsFixture(_)));
        assert_eq!(updated.exercise, original_command.exercise);
        assert_eq!(updated.assertions, original_command.assertions);
        assert_eq!(updated.argument_failures, original_command.argument_failures);
        assert!(updated.modeled_fields.contains("caps-managers"));

        let mut bad_capture = capture;
        bad_capture.row.insert("caps-managers".into(), "invalid-address".into());
        let failed = replay(&[bad_capture]);
        assert_eq!(failed.failures.len(), 1);
        let before = report.clone();
        assert!(reconcile_fields(&mut report, &failed).is_empty());
        assert_eq!(report, before);
    }
}
