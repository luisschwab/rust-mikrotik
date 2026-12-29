// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;

use mikrotik_qemu_runner::MikrotikDConfig;
use mikrotik_qemu_runner::RouterCommand;

use super::inventory::CommandCoverage;
use super::inventory::CommandExercise;
use super::inventory::CommandInventory;
use super::inventory::CommandOrigin;
use super::inventory::DiscoveryStatus;
use super::scenario::command_candidates;
use super::scenario::isolate_topology_interfaces;
use super::scenario::reusable_discovery;
use super::*;

#[test]
fn isolated_audits_preserve_interfaces_and_arbitrary_fixture_values() {
    let command = RouterCommand::new("/system/script/add")
        .with_attribute("name", "ether2-fixture")
        .with_attribute("source", ":put ether3")
        .with_attribute("comment", "ether4");
    let original = MikrotikDConfig::new("owned").with_bootstrap(command);
    let isolated = isolate_topology_interfaces(original.clone());
    assert_eq!(isolated.bootstrap, original.bootstrap);
    assert_eq!(isolated.isolated_ethernet_ports(), 3);
    let larger = original.with_isolated_ethernet_ports(6);
    assert_eq!(isolate_topology_interfaces(larger.clone()), larger);
}

fn observation(version: &str, field: &str, ignored: bool) -> SchemaObservation {
    SchemaObservation {
        router_os_version: version.to_owned(),
        command: "/system/identity/print".to_owned(),
        model: "mikrotik_types::api::system::Identity".to_owned(),
        observed_fields: BTreeSet::from([field.to_owned()]),
        ignored_fields: if ignored {
            BTreeSet::from([field.to_owned()])
        } else {
            BTreeSet::new()
        },
        modeled_fields: BTreeSet::from(["name".to_owned()]),
    }
}

#[test]
fn reused_discovery_can_seed_another_fresh_audit() {
    let mut inventory = CommandInventory {
        router: "cached".to_owned(),
        router_os_version: "6.49.22".to_owned(),
        discovery: DiscoveryStatus::Reused,
        discovery_failures: Vec::new(),
        commands: Vec::new(),
    };
    assert!(reusable_discovery(&inventory));
    inventory.discovery = DiscoveryStatus::Incomplete;
    assert!(!reusable_discovery(&inventory));
    inventory.discovery = DiscoveryStatus::Complete;
    inventory.discovery_failures.push(inventory::CommandFailure {
        command: "/console/inspect".to_owned(),
        kind: inventory::CommandFailureKind::Timeout,
        message: "discovery did not finish".to_owned(),
    });
    assert!(!reusable_discovery(&inventory));
}

#[test]
fn cross_version_candidates_include_proven_aliases_without_copying_results() {
    let mut discovered = inventory::empty_coverage("/system/identity/reset".to_owned(), CommandOrigin::Discovered);
    discovered.arguments.insert("name".to_owned());
    let mut alias = inventory::empty_coverage("/ping".to_owned(), CommandOrigin::Fixture);
    alias.arguments.insert("address".to_owned());
    alias.exercise = CommandExercise::Bootstrap { calls: 1 };
    let guessed = inventory::empty_coverage("/nonexistent/reset".to_owned(), CommandOrigin::Candidate);
    let inventory = CommandInventory {
        router: "cached".to_owned(),
        router_os_version: "7.24.5".to_owned(),
        discovery: DiscoveryStatus::Complete,
        discovery_failures: Vec::new(),
        commands: vec![discovered, alias, guessed],
    };
    let candidates = command_candidates([&inventory]);
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates["/ping"], BTreeSet::from(["address".to_owned()]));
    assert!(candidates.contains_key("/system/identity/reset"));
    assert!(!candidates.contains_key("/nonexistent/reset"));
    assert_eq!(inventory.commands[1].exercise, CommandExercise::Bootstrap { calls: 1 });
    assert!(command_candidates([]).is_empty());
}

#[test]
fn reports_merge_and_format_ignored_fields_deterministically() {
    let mut report = SchemaAuditReport {
        observations: vec![observation("7.24.2", "name", false)],
        ..SchemaAuditReport::default()
    };
    report.merge(SchemaAuditReport {
        observations: vec![observation("7.24.2", "future-field", true)],
        ..SchemaAuditReport::default()
    });

    assert!(!report.is_clean());
    assert_eq!(report.observations.len(), 1);
    assert_eq!(
        report.observations[0].observed_fields,
        BTreeSet::from(["future-field".to_owned(), "name".to_owned()])
    );
    assert_eq!(
        report.format_ignored_fields(),
        "RouterOS 7.24.2 | /system/identity/print | mikrotik_types::api::system::Identity\n  - future-field\n"
    );
    assert_eq!(report.field_baseline().format, SCHEMA_BASELINE_FORMAT);
}

#[test]
fn baseline_allows_missing_conditional_fields_but_rejects_new_fields_and_endpoints() {
    let mut baseline = SchemaAuditReport {
        observations: vec![observation("7.24.2", "name", false)],
        ..SchemaAuditReport::default()
    }
    .field_baseline();
    baseline.observations[0].fields.insert("conditional".to_owned());

    let mut actual = baseline.clone();
    actual.observations[0].fields.remove("conditional");
    assert!(baseline.contains_observations(&actual));
    let mut updated = actual.clone();
    updated.retain_prior_fields(&baseline);
    assert_eq!(updated, baseline);

    actual.observations[0].fields.insert("new-field".to_owned());
    assert!(!baseline.contains_observations(&actual));
    actual.observations[0].fields.remove("new-field");
    actual.observations[0].model.push_str("Changed");
    assert!(!baseline.contains_observations(&actual));
    actual.observations[0].model = baseline.observations[0].model.clone();
    actual.format += 1;
    assert!(!baseline.contains_observations(&actual));
}

#[test]
fn baseline_allows_known_conditional_field_on_another_version() {
    let mut baseline = SchemaAuditReport {
        observations: vec![
            observation("7.24.1", "name", false),
            observation("7.24.2", "name", false),
        ],
        ..SchemaAuditReport::default()
    }
    .field_baseline();
    baseline.observations[1].fields.insert("conditional".to_owned());

    let mut actual = baseline.clone();
    actual.observations[0].fields.insert("conditional".to_owned());
    actual.observations[1].fields.remove("conditional");
    assert!(baseline.contains_observations(&actual));

    actual.observations.reverse();
    assert!(baseline.contains_observations(&actual));
    actual.observations[0] = actual.observations[1].clone();
    assert!(!baseline.contains_observations(&actual));
    actual = baseline.clone();

    actual.observations[0].fields.insert("unknown".to_owned());
    assert!(!baseline.contains_observations(&actual));
}

#[test]
fn decode_failures_make_a_report_unclean() {
    let report = SchemaAuditReport {
        observations: Vec::new(),
        decode_failures: vec![SchemaDecodeFailure {
            router_os_version: "7.24.2".to_owned(),
            command: "/system/license/print".to_owned(),
            model: "mikrotik_types::api::system::License".to_owned(),
            row_index: 0,
            message: "invalid digit found in string".to_owned(),
        }],
        ..SchemaAuditReport::default()
    };

    assert!(!report.is_clean());
    assert!(
        report
            .format_problems()
            .contains("decode error: invalid digit found in string")
    );
}

#[test]
fn guest_failures_survive_merging_successful_observations() {
    let mut report = SchemaAuditReport {
        target_failures: vec![SchemaTargetFailure {
            router_os_version: "7.24.5".to_owned(),
            router: "R26".to_owned(),
            message: "bootstrap /interface/bridge/add failed".to_owned(),
        }],
        ..SchemaAuditReport::default()
    };
    report.merge(SchemaAuditReport {
        observations: vec![observation("6.49.22", "name", false)],
        ..SchemaAuditReport::default()
    });
    assert!(!report.is_clean());
    assert_eq!(report.observations.len(), 1);
    assert_eq!(report.target_failures.len(), 1);
    assert!(report.format_problems().contains("/interface/bridge/add"));
}

#[test]
fn populated_discovered_prints_without_models_fail_the_audit() {
    let command = CommandCoverage {
        command: "/ip/new-menu/print".to_owned(),
        origin: CommandOrigin::Discovered,
        bootstrap_calls: 0,
        assertions: 0,
        arguments: BTreeSet::new(),
        readable_properties: BTreeSet::new(),
        unsettable_properties: BTreeSet::new(),
        model: None,
        modeled_fields: BTreeSet::new(),
        observed_fields: BTreeSet::from(["name".to_owned()]),
        returned_properties: BTreeSet::new(),
        verified_properties: BTreeSet::new(),
        verified_arguments: BTreeSet::new(),
        rejected_arguments: BTreeSet::new(),
        argument_failures: Vec::new(),
        property_failures: Vec::new(),
        unmodeled_properties: BTreeSet::new(),
        unobserved_model_fields: BTreeSet::new(),
        exercise: CommandExercise::Read { rows: 1 },
    };
    let mut report = SchemaAuditReport {
        inventories: vec![CommandInventory {
            router: "R26".to_owned(),
            router_os_version: "7.24.5".to_owned(),
            discovery: DiscoveryStatus::Complete,
            discovery_failures: Vec::new(),
            commands: vec![command],
        }],
        ..SchemaAuditReport::default()
    };
    assert!(!report.is_clean());
    assert!(
        report
            .format_problems()
            .contains("populated print endpoint has no typed model")
    );
    report.inventories[0].commands[0].exercise = CommandExercise::Read { rows: 0 };
    assert!(report.is_clean());
}

#[test]
fn incomplete_command_discovery_fails_the_audit() {
    let report = SchemaAuditReport {
        inventories: vec![CommandInventory {
            router: "R26".to_owned(),
            router_os_version: "7.24.5".to_owned(),
            discovery: DiscoveryStatus::Incomplete,
            discovery_failures: Vec::new(),
            commands: Vec::new(),
        }],
        ..SchemaAuditReport::default()
    };
    assert!(!report.is_clean());
    assert!(report.format_problems().contains("command discovery incomplete"));
}
