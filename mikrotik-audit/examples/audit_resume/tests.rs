// SPDX-License-Identifier: MIT OR Apache-2.0

//! Small deterministic inventories exercise the gate without requiring CHR images.

use core::time::Duration;
use std::env;
use std::fs;
use std::io;
use std::sync::Mutex;
use std::sync::mpsc;

use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_audit::schema_audit::inventory::CommandFailure;
use mikrotik_audit::schema_audit::inventory::CommandFailureKind;
use mikrotik_audit::schema_audit::inventory::DiscoveryStatus;
use mikrotik_audit::schema_audit::inventory::FixtureRequirement;
use serde_json::json;

use super::CONTRACTS;
use super::Job;
use super::matrix::Plan;
use super::matrix::Setup;
use super::matrix::merge;
use super::progress::render;
use super::run_batch;

/// Two discovered commands share one owned fixture.
fn sample() -> SchemaAuditReport {
    let commands: Vec<_> = CONTRACTS[0]
        .paths
        .iter()
        .map(|path| {
            json!({
                "command": path, "origin": "Discovered", "arguments": [], "readable_properties": [],
                "modeled_fields": [], "observed_fields": [], "unmodeled_properties": [], "unobserved_model_fields": [],
                "exercise":{"NeedsFixture":"Configuration"}
            })
        })
        .collect();
    serde_json::from_value(json!({
        "inventories":[{"router":"test","router_os_version":"7.25","discovery":"Complete",
            "discovery_failures":[],"commands":commands}],"observations":[],"decode_failures":[],"target_failures":[]
    }))
    .unwrap()
}

#[test]
fn one_job_per_release_includes_missing_paths_and_excludes_hardware() {
    let mut report = sample();
    let mut other = report.inventories[0].clone();
    other.router_os_version = "7.25.1".into();
    other.commands.pop();
    other.commands[0].exercise = CommandExercise::NeedsFixture(FixtureRequirement::Hardware);
    report.inventories.push(other);
    let plan = Plan::build(&report).unwrap();
    assert_eq!(
        (
            plan.counts.open,
            plan.counts.missing,
            plan.counts.total,
            plan.jobs.len()
        ),
        (3, 1, 3, 2)
    );
    assert_eq!(plan.gaps["7.25.1"], [CONTRACTS[0].paths[1]]);
    report.inventories[1].discovery = DiscoveryStatus::Incomplete;
    assert!(Plan::build(&report).is_err());
}

#[test]
fn zero_assertions_stay_open_and_repeated_merges_preserve_verified_state() {
    let mut report = sample();
    let mut fresh = sample();
    for entry in &mut fresh.inventories[0].commands {
        entry.exercise = CommandExercise::ProbedMutation { assertions: 0 };
    }
    assert_eq!(Plan::build(&fresh).unwrap().counts.open, 2);
    for entry in &mut fresh.inventories[0].commands {
        entry.exercise = CommandExercise::ProbedMutation { assertions: 3 };
        entry.assertions = 3;
    }
    merge(&mut report, fresh.clone()).unwrap();
    merge(&mut report, fresh).unwrap();
    let plan = Plan::build(&report).unwrap();
    assert_eq!((plan.counts.verified, plan.counts.total, plan.jobs.len()), (2, 2, 0));
    assert_eq!(report.inventories.len(), 1);
}

#[test]
fn empty_capture_only_proves_native_absence_and_mismatched_attempts_fail() {
    let root = env::temp_dir().join(format!("chr-resume-test-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let job = Job {
        version: "7.25",
        contract: &CONTRACTS[0],
    };
    let mut report = sample();
    let path = root.join("report.json");
    let save = |report: &SchemaAuditReport| fs::write(&path, serde_json::to_vec(report).unwrap()).unwrap();
    fs::write(root.join("capture.jsonl"), "").unwrap();
    assert!(job.validate(&root).is_err());
    for entry in &mut report.inventories[0].commands {
        entry.exercise = CommandExercise::Unavailable(CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::Unsupported,
            message: "unsupported".into(),
        });
    }
    save(&report);
    assert!(job.validate(&root).is_ok());
    assert!(
        Job {
            version: "7.25.1",
            ..job
        }
        .validate(&root)
        .is_err()
    );
    report.inventories[0].commands[0].exercise = CommandExercise::ProbedMutation { assertions: 3 };
    report.inventories[0].commands[0].assertions = 3;
    save(&report);
    assert!(job.validate(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn progress_weights_pairs_and_preserves_pending_releases_and_notes() {
    let mut report = sample();
    let mut other = report.inventories[0].clone();
    other.router_os_version = "7.25.1".into();
    other.commands.pop();
    other.commands[0].exercise = CommandExercise::NeedsFixture(FixtureRequirement::Hardware);
    report.inventories[0].commands[0].exercise = CommandExercise::Read { rows: 1 };
    report.inventories.push(other);
    let plan = Plan::build(&report).unwrap();
    let template = "Title\n<!-- chr-progress:start -->\nold\n<!-- chr-progress:end -->\nNotes";
    let result = render(&plan, template).unwrap();
    let mut table = result.lines().filter(|line| line.starts_with('|'));
    let widths = |line: &str| line.split('|').map(|cell| cell.chars().count()).collect::<Vec<_>>();
    let header = widths(table.next().unwrap());
    assert!(table.all(|line| widths(line) == header));
    let compact = result.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(compact.contains("| 7.25 | 1 | 0 | 1 | 0 | 2 | 50.00% |"));
    assert!(compact.contains("| 7.25.1 | 0 | 0 | 1 | 1 | 1 | 0.00% |"));
    assert!(compact.contains("| 7.25.3 | — | — | — | — | — | Pending |"));
    assert!(compact.ends_with("| **Total** | 1 | 0 | 2 | 1 | 3 | 33.33% | <!-- chr-progress:end --> Notes"));
    assert!(result.starts_with("Title\n"));
    assert_eq!(render(&plan, &result).unwrap(), result);
    assert!(render(&plan, "no markers").is_err());
    assert!(render(&plan, &template.repeat(2)).is_err());
}

#[test]
fn verified_fixture_is_published_while_an_earlier_guest_is_still_running() {
    let batch = ["7.25", "7.25.1", "7.25.2"].map(|version| Job {
        version,
        contract: &CONTRACTS[0],
    });
    let (notify, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    let mut published = Vec::new();
    let failed = run_batch(
        &batch,
        |job| {
            match job.version {
                "7.25" => wait
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(io::Error::other)?,
                "7.25.2" => return Err(io::Error::other("failed validation")),
                _ => {}
            }
            Ok(())
        },
        |job, ()| {
            published.push(job.version);
            if job.version == "7.25.1" {
                notify.send(()).unwrap();
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(published, ["7.25.1", "7.25"]);
    assert_eq!(failed, 1);
}

#[test]
fn fixture_groups_keep_unasserted_resets_and_union_fields_across_releases() {
    let mut report = sample();
    let commands = &mut report.inventories[0].commands;
    commands[0].command = "/row/reset".into();
    commands[0].arguments.insert("numbers".into());
    commands[0].exercise = CommandExercise::ProbedMutation { assertions: 0 };
    commands[1].command = "/settings/reset".into();
    for (version, command, field) in [("7.25", "/row/print", "first"), ("7.24", "/other/print", "second")] {
        report.observations.push(
            serde_json::from_value(json!({
                "router_os_version":version,"command":command,"model":"Example",
                "observed_fields":[field],"ignored_fields":[],"modeled_fields":["first","second","third"]
            }))
            .unwrap(),
        );
    }
    let plan = Plan::build(&report).unwrap();
    assert_eq!(plan.fixtures.len(), 2);
    assert!(plan.fixtures[&Setup::RowReset]["/row/reset"].contains("7.25"));
    assert!(plan.fixtures[&Setup::SettingsReset]["/settings/reset"].contains("7.25"));
    let missing = &plan.field_gaps["Example"];
    assert_eq!(missing.commands.len(), 2);
    assert_eq!(missing.fields.len(), 1);
    assert!(missing.fields.contains("third"));
}
