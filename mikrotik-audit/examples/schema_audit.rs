// SPDX-License-Identifier: MIT OR Apache-2.0

//! Audit supported CHR responses against the checked-in field baseline.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_audit::schema_audit::CommandEvidenceBaseline;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::SchemaFieldBaseline;
use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_audit::schema_audit::inventory::CommandInventory;
use mikrotik_audit::schema_audit::inventory::CommandOrigin;
use mikrotik_audit::schema_audit::inventory::DiscoveryStatus;
use mikrotik_audit::schema_audit::inventory::FixtureRequirement;
use mikrotik_audit::schema_audit::replay::enable_capture;
use mikrotik_audit::schema_audit::scenario::audit_scenario_schema;
use mikrotik_audit::schema_audit::scenario::audit_scenario_schema_fixture_only;
use mikrotik_audit::schema_audit::scenario::audit_scenario_schema_lifecycle_only;
use mikrotik_audit::schema_audit::scenario::audit_scenario_schema_with_discovery;
use mikrotik_audit::schema_audit::scenario::audit_scenario_schema_with_discovery_cache;
use mikrotik_common::logging::init_tracing;
use mikrotik_crawler::DEFAULT_WORKER_STACK_SIZE;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use tracing::Level;

/// Audit supported CHR response fields.
#[derive(FromArgs)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Argh exposes independent CLI switches as bool fields"
)]
struct Args {
    /// opt-in sanitized native response JSONL destination
    #[argh(option)]
    capture: Option<PathBuf>,
    /// discover console commands and exercise finite print endpoints as well
    #[argh(switch)]
    discover: bool,
    /// read asserted fixture print rows without generic command probes
    #[argh(switch)]
    fixture_only: bool,
    /// audit reboot, reset, and shutdown on clean disposable guests
    #[argh(switch)]
    lifecycle_only: bool,
    /// replace the checked-in observed-field baseline
    #[argh(switch)]
    update: bool,
    /// replace the checked-in positive command evidence baseline
    #[argh(switch)]
    update_commands: bool,
    /// fail while any discovered CHR command lacks execution evidence
    #[argh(switch)]
    require_complete: bool,
    /// audit only these scenario manifests instead of the complete baseline set
    #[argh(option)]
    manifest: Vec<PathBuf>,
    /// write the complete audit report as JSON before validation
    #[argh(option)]
    output: Option<PathBuf>,
    /// validate an existing audit report without rebooting guests
    #[argh(option)]
    report: Option<PathBuf>,
    /// reuse complete v6 command trees from this saved audit while probing fresh guests
    #[argh(option)]
    reuse_discovery: Option<PathBuf>,
}

/// Run both the representative configuration and complete version audits.
async fn collect_report(
    workspace: &Path,
    manifests: &[PathBuf],
    discover: bool,
    fixture_only: bool,
    lifecycle_only: bool,
    cached: Option<&SchemaAuditReport>,
) -> Result<SchemaAuditReport, Box<dyn Error>> {
    let default_manifests = [
        workspace.join("mikrotik-qemu-runner/scenarios/config-stress.toml"),
        workspace.join("mikrotik-qemu-runner/scenarios/version-stress-test.toml"),
    ];
    let manifests = if manifests.is_empty() {
        default_manifests.as_slice()
    } else {
        manifests
    };
    let mut report = SchemaAuditReport::default();
    for manifest in manifests {
        report.merge(if lifecycle_only {
            audit_scenario_schema_lifecycle_only(manifest).await?
        } else if fixture_only {
            audit_scenario_schema_fixture_only(manifest).await?
        } else if discover {
            if let Some(cached) = cached {
                audit_scenario_schema_with_discovery_cache(manifest, cached).await?
            } else {
                audit_scenario_schema_with_discovery(manifest).await?
            }
        } else {
            audit_scenario_schema(manifest).await?
        });
    }
    Ok(report)
}

/// Full and baseline-refresh audits must actually include every catalog release.
fn missing_catalog_versions(report: &SchemaAuditReport) -> Vec<&'static str> {
    let observed = report
        .inventories
        .iter()
        .map(|inventory| inventory.router_os_version.as_str())
        .collect::<BTreeSet<_>>();
    ROUTEROS_VERSIONS
        .iter()
        .map(|version| version.as_str())
        .filter(|version| !observed.contains(version))
        .collect()
}

/// Count unresolved CHR command/version entries without treating physical
/// hardware commands or terminal-only editors as binary API coverage gaps.
fn incomplete_command_coverage(report: &SchemaAuditReport) -> (usize, Vec<String>) {
    let mut count = 0;
    let mut examples = Vec::new();
    let known_software = report
        .inventories
        .iter()
        .flat_map(|inventory| &inventory.commands)
        .filter(|entry| {
            !matches!(
                entry.exercise,
                CommandExercise::ConsoleOnly | CommandExercise::NeedsFixture(FixtureRequirement::Hardware)
            ) && (entry.origin == CommandOrigin::Discovered
                || matches!(
                    entry.exercise,
                    CommandExercise::Bootstrap { calls: 1.. }
                        | CommandExercise::Read { .. }
                        | CommandExercise::Sampled { rows: 1.. }
                        | CommandExercise::ProbedMutation { assertions: 1.. }
                        | CommandExercise::CheckedRejection { assertions: 1.. }
                        | CommandExercise::CheckedNoOp { assertions: 1.. }
                ))
        })
        .map(|entry| entry.command.as_str())
        .collect::<BTreeSet<_>>();
    for inventory in &report.inventories {
        let present = inventory
            .commands
            .iter()
            .map(|entry| entry.command.as_str())
            .collect::<BTreeSet<_>>();
        for command in known_software.difference(&present) {
            count += 1;
            if examples.len() < 20 {
                examples.push(format!(
                    "RouterOS {} {command}: absent from inventory; needs a fresh availability probe",
                    inventory.router_os_version
                ));
            }
        }
        if !matches!(inventory.discovery, DiscoveryStatus::Complete | DiscoveryStatus::Reused) {
            count += 1;
            if examples.len() < 20 {
                examples.push(format!(
                    "RouterOS {} discovery {:?}",
                    inventory.router_os_version, inventory.discovery
                ));
            }
        }
        for entry in &inventory.commands {
            if !matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(
                    FixtureRequirement::Configuration
                        | FixtureRequirement::PopulatedRow
                        | FixtureRequirement::Arguments
                        | FixtureRequirement::Lifecycle
                        | FixtureRequirement::PeerOrTraffic
                        | FixtureRequirement::InteractiveOrStreaming
                ) | CommandExercise::Failed(_)
                    | CommandExercise::ProbedMutation { assertions: 0 }
                    | CommandExercise::CheckedRejection { assertions: 0 }
                    | CommandExercise::CheckedNoOp { assertions: 0 }
                    | CommandExercise::Bootstrap { calls: 0 }
                    | CommandExercise::Sampled { rows: 0 }
            ) {
                continue;
            }
            count += 1;
            if examples.len() < 20 {
                examples.push(format!(
                    "RouterOS {} {}: {:?}",
                    inventory.router_os_version, entry.command, entry.exercise
                ));
            }
        }
    }
    (count, examples)
}

/// Fail the strict CHR software-command gate with a bounded diagnostic.
fn require_complete_coverage(report: &SchemaAuditReport) -> Result<(), Box<dyn Error>> {
    let (count, examples) = incomplete_command_coverage(report);
    if count > 0 {
        return Err(io::Error::other(format!(
            "{count} CHR command/version or discovery gaps remain (first {}):\n{}",
            examples.len(),
            examples.join("\n")
        ))
        .into());
    }
    Ok(())
}

/// A partial refresh must not discard baseline records for untested releases.
fn require_complete_field_catalog(report: &SchemaAuditReport) -> Result<(), Box<dyn Error>> {
    let observed = report
        .observations
        .iter()
        .map(|entry| entry.router_os_version.as_str())
        .collect::<BTreeSet<_>>();
    let missing = ROUTEROS_VERSIONS
        .iter()
        .map(|version| version.as_str())
        .filter(|version| !observed.contains(version))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(io::Error::other(format!(
            "field baseline refresh needs every catalog version; missing {}. Merge focused evidence with a full catalog report before refreshing",
            missing.join(", ")
        )).into());
    }
    Ok(())
}

/// Keep typed decoding and configured endpoint failures fatal in every mode.
fn require_clean_report(report: &SchemaAuditReport) -> Result<(), Box<dyn Error>> {
    if !report.is_clean() {
        return Err(io::Error::other(format!(
            "RouterOS response schema problems:\n{}",
            report.format_problems()
        ))
        .into());
    }
    Ok(())
}

/// Summarize positive evidence and outstanding fixtures for one guest.
fn print_inventory(inventory: &CommandInventory) {
    let discovered = inventory
        .commands
        .iter()
        .filter(|entry| entry.origin == CommandOrigin::Discovered)
        .count();
    let populated_reads = inventory
        .commands
        .iter()
        .filter(|entry| matches!(entry.exercise, CommandExercise::Read { rows } if rows > 0))
        .count();
    let empty_reads = inventory
        .commands
        .iter()
        .filter(|entry| matches!(entry.exercise, CommandExercise::Read { rows: 0 }))
        .count();
    let sampled = inventory
        .commands
        .iter()
        .filter(|entry| matches!(entry.exercise, CommandExercise::Sampled { .. }))
        .count();
    let mutations = inventory
        .commands
        .iter()
        .filter(|entry| matches!(entry.exercise, CommandExercise::ProbedMutation { .. }))
        .count();
    let verified_properties = inventory
        .commands
        .iter()
        .map(|entry| entry.verified_properties.len())
        .sum::<usize>();
    let returned_properties = inventory
        .commands
        .iter()
        .map(|entry| entry.returned_properties.len())
        .sum::<usize>();
    let property_failures = inventory
        .commands
        .iter()
        .map(|entry| entry.property_failures.len())
        .sum::<usize>();
    let verified_arguments = inventory
        .commands
        .iter()
        .map(|entry| entry.verified_arguments.len())
        .sum::<usize>();
    let argument_failures = inventory
        .commands
        .iter()
        .map(|entry| entry.argument_failures.len())
        .sum::<usize>();
    let assertions = inventory
        .commands
        .iter()
        .map(|entry| {
            entry.assertions
                + match entry.exercise {
                    CommandExercise::ProbedMutation { assertions } => assertions,
                    _ => 0,
                }
        })
        .sum::<usize>();
    let configured = inventory
        .commands
        .iter()
        .filter(|entry| entry.bootstrap_calls > 0)
        .count();
    let needs_fixture = inventory
        .commands
        .iter()
        .filter(|entry| matches!(entry.exercise, CommandExercise::NeedsFixture(_)))
        .count();
    let failed = inventory
        .commands
        .iter()
        .filter(|entry| matches!(entry.exercise, CommandExercise::Failed(_)))
        .count();
    let unavailable = inventory
        .commands
        .iter()
        .filter(|entry| matches!(entry.exercise, CommandExercise::Unavailable(_)))
        .count();
    let console_only = inventory
        .commands
        .iter()
        .filter(|entry| matches!(entry.exercise, CommandExercise::ConsoleOnly))
        .count();
    println!(
        "RouterOS {} ({}): discovery {:?}; {discovered} discovered commands, {populated_reads} populated reads, {empty_reads} empty reads, {sampled} sampled streams, {mutations} fixture mutations, {returned_properties} get scalar returns, {verified_properties} matching print values, {property_failures} get discrepancies, {verified_arguments} verified set arguments, {argument_failures} set discrepancies, {configured} fixture commands, {assertions} assertions, {unavailable} unavailable candidate paths, {console_only} console-only editors, {failed} failed probes, {needs_fixture} commands need fixtures",
        inventory.router_os_version, inventory.router, inventory.discovery
    );
}

/// Replace the repeatable command baseline with evidence from this complete
/// catalog run. Unioning one-off supplementary observations into it makes the
/// ordinary catalog audit fail even when every catalog fixture still passes.
fn update_command_baseline(path: &Path, baseline: &CommandEvidenceBaseline) -> Result<(), Box<dyn Error>> {
    let mut json = serde_json::to_string_pretty(baseline)?;
    json.push('\n');
    fs::write(path, json)?;
    Ok(())
}

/// Load only complete same-version command syntax for fresh guest reprobes.
fn load_discovery_cache(args: &Args) -> Result<Option<SchemaAuditReport>, Box<dyn Error>> {
    if args.reuse_discovery.is_some() && (!args.discover || args.report.is_some()) {
        return Err(
            io::Error::other("--reuse-discovery requires --discover and cannot be combined with --report").into(),
        );
    }
    Ok(args
        .reuse_discovery
        .as_ref()
        .map(|path| fs::read(path).and_then(|contents| serde_json::from_slice(&contents).map_err(io::Error::other)))
        .transpose()?)
}

/// Reject incompatible report, fixture, and baseline modes before collecting guests.
fn validate_args(args: &Args) -> Result<(), Box<dyn Error>> {
    if args.require_complete
        && (args.fixture_only
            || args.lifecycle_only
            || args.update
            || args.update_commands
            || (!args.discover && args.report.is_none()))
    {
        return Err(io::Error::other(
            "--require-complete needs --discover or --report and excludes fixture/lifecycle/update modes",
        )
        .into());
    }
    if args.update_commands && !args.discover {
        return Err(io::Error::other("--update-commands requires --discover").into());
    }
    if (args.fixture_only || args.lifecycle_only)
        && (args.discover
            || (args.fixture_only && args.lifecycle_only)
            || args.update
            || args.update_commands
            || args.report.is_some()
            || args.reuse_discovery.is_some()
            || args.manifest.is_empty())
    {
        return Err(io::Error::other(
            "--fixture-only/--lifecycle-only require --manifest, are mutually exclusive, and exclude full-audit flags",
        )
        .into());
    }
    if args.report.is_some() && !args.manifest.is_empty() {
        return Err(io::Error::other("--report cannot be combined with --manifest").into());
    }
    Ok(())
}

/// Use the crawler's stack bound for the same large typed snapshot futures.
fn main() -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(DEFAULT_WORKER_STACK_SIZE)
        .build()?
        .block_on(run_cli())
}

/// Execute the selected audit and retain its field and command evidence.
async fn run_cli() -> Result<(), Box<dyn Error>> {
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    let args: Args = argh::from_env();
    if let Some(path) = &args.capture {
        enable_capture(path.clone())?;
    }
    let workspace = workspace_root()?;
    let baseline_path = workspace.join("mikrotik-audit/tests/fixtures/routeros-fields.json");
    let command_baseline_path = workspace.join("mikrotik-audit/tests/fixtures/routeros-commands.json");
    validate_args(&args)?;
    let cached = load_discovery_cache(&args)?;
    let report = if let Some(path) = &args.report {
        serde_json::from_slice::<SchemaAuditReport>(&fs::read(path)?)?
    } else {
        collect_report(
            &workspace,
            &args.manifest,
            args.discover,
            args.fixture_only,
            args.lifecycle_only,
            cached.as_ref(),
        )
        .await?
    };

    if (args.discover && (args.manifest.is_empty() || args.update_commands)) || args.require_complete {
        let missing = missing_catalog_versions(&report);
        if !missing.is_empty() {
            return Err(io::Error::other(format!(
                "catalog versions missing from command audit: {}",
                missing.join(", ")
            ))
            .into());
        }
    }

    if let Some(output) = &args.output {
        let mut json = serde_json::to_string_pretty(&report)?;
        json.push('\n');
        fs::write(output, json)?;
        println!("wrote {}", output.display());
    }
    for inventory in &report.inventories {
        print_inventory(inventory);
    }

    require_clean_report(&report)?;

    if args.require_complete {
        require_complete_coverage(&report)?;
    }

    if args.discover {
        let command_baseline = report.command_evidence_baseline();
        if args.update_commands {
            update_command_baseline(&command_baseline_path, &command_baseline)?;
            println!("updated {}", command_baseline_path.display());
        } else if args.manifest.is_empty() {
            let expected =
                serde_json::from_str::<CommandEvidenceBaseline>(&fs::read_to_string(&command_baseline_path)?)?;
            let missing = expected.missing_from(&command_baseline);
            if !missing.is_empty() {
                return Err(
                    io::Error::other(format!("RouterOS command evidence regressed:\n{}", missing.join("\n"))).into(),
                );
            }
        }
    }

    let mut baseline = report.field_baseline();
    if !args.manifest.is_empty() {
        if !args.discover && !args.fixture_only {
            println!("{}", serde_json::to_string_pretty(&baseline)?);
        }
        return Ok(());
    }
    if args.update {
        require_complete_field_catalog(&report)?;
        match fs::read_to_string(&baseline_path) {
            Ok(contents) => {
                let prior = serde_json::from_str::<SchemaFieldBaseline>(&contents)?;
                baseline.retain_prior_fields(&prior);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut json = serde_json::to_string_pretty(&baseline)?;
        json.push('\n');
        fs::write(&baseline_path, json)?;
        println!("updated {}", baseline_path.display());
        return Ok(());
    }

    let expected = serde_json::from_str::<SchemaFieldBaseline>(&fs::read_to_string(&baseline_path)?)?;
    if !expected.contains_observations(&baseline) {
        return Err(io::Error::other(format!(
            "RouterOS response-field baseline changed; inspect the schema diff and run with --update when intentional\n{}",
            serde_json::to_string_pretty(&baseline)?
        ))
        .into());
    }

    println!(
        "RouterOS schema audit passed with {} version/command/model observations",
        baseline.observations.len()
    );
    Ok(())
}

/// Locate the repository containing this audit example.
fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    Ok(PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| io::Error::other("crawler crate has no workspace parent"))?
        .to_path_buf())
}

#[cfg(test)]
mod tests {
    use mikrotik_audit::schema_audit::SchemaObservation;

    use super::*;

    #[test]
    fn lifecycle_flags_require_an_explicit_isolated_manifest() {
        let mut args: Args =
            Args::from_args(&["schema_audit"], &["--lifecycle-only", "--manifest", "guest.toml"]).unwrap();
        assert!(validate_args(&args).is_ok());
        args.require_complete = true;
        assert!(validate_args(&args).is_err());
        args.require_complete = false;
        args.discover = true;
        assert!(validate_args(&args).is_err());
        args.discover = false;
        args.manifest.clear();
        assert!(validate_args(&args).is_err());
    }

    #[test]
    fn field_refresh_rejects_partial_catalog_before_writing() {
        let mut report = SchemaAuditReport::default();
        assert!(require_complete_field_catalog(&report).is_err());
        for version in ROUTEROS_VERSIONS {
            report.observations.push(SchemaObservation {
                router_os_version: version.as_str().to_owned(),
                command: "/file/read".to_owned(),
                model: "FileReadChunk".to_owned(),
                observed_fields: BTreeSet::new(),
                ignored_fields: BTreeSet::new(),
                modeled_fields: BTreeSet::new(),
            });
        }
        assert!(require_complete_field_catalog(&report).is_ok());
        report.observations.pop();
        assert!(require_complete_field_catalog(&report).is_err());
    }

    #[test]
    fn command_baseline_refresh_replaces_prior_one_off_evidence() {
        let path = std::env::temp_dir().join(format!("schema-audit-command-baseline-{}.json", std::process::id()));
        let prior = r#"{"format":3,"entries":[{"router_os_version":"7.24.5","command":"/old/get","returned_properties":[],"verified_properties":[],"kinds":["FiniteRead"]}]}"#;
        fs::write(&path, prior).unwrap();
        let current = CommandEvidenceBaseline {
            format: 4,
            entries: Vec::new(),
        };
        update_command_baseline(&path, &current).unwrap();
        let refreshed = serde_json::from_slice::<CommandEvidenceBaseline>(&fs::read(&path).unwrap()).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(refreshed, current);
    }

    #[test]
    fn full_command_audit_requires_every_catalog_version() {
        assert_eq!(
            missing_catalog_versions(&SchemaAuditReport::default()).len(),
            ROUTEROS_VERSIONS.len()
        );
    }

    #[test]
    fn complete_coverage_counts_software_gaps_and_failures() {
        use mikrotik_audit::schema_audit::inventory::CommandCoverage;

        let command = |path: &str, exercise| CommandCoverage {
            command: path.to_owned(),
            origin: CommandOrigin::Discovered,
            bootstrap_calls: 0,
            assertions: 0,
            arguments: BTreeSet::new(),
            readable_properties: BTreeSet::new(),
            unsettable_properties: BTreeSet::new(),
            model: None,
            modeled_fields: BTreeSet::new(),
            observed_fields: BTreeSet::new(),
            returned_properties: BTreeSet::new(),
            verified_properties: BTreeSet::new(),
            verified_arguments: BTreeSet::new(),
            rejected_arguments: BTreeSet::new(),
            argument_failures: Vec::new(),
            property_failures: Vec::new(),
            unmodeled_properties: BTreeSet::new(),
            unobserved_model_fields: BTreeSet::new(),
            exercise,
        };
        let report = SchemaAuditReport {
            inventories: vec![CommandInventory {
                router: "R01".to_owned(),
                router_os_version: "7.24.5".to_owned(),
                discovery: DiscoveryStatus::Complete,
                discovery_failures: Vec::new(),
                commands: vec![
                    command(
                        "/ip/address/add",
                        CommandExercise::NeedsFixture(FixtureRequirement::Configuration),
                    ),
                    command(
                        "/interface/wifi/radio/get",
                        CommandExercise::NeedsFixture(FixtureRequirement::Hardware),
                    ),
                    command("/ip/address/edit", CommandExercise::ConsoleOnly),
                    command("/ip/address/reset", CommandExercise::ProbedMutation { assertions: 0 }),
                    command("/tool/monitor", CommandExercise::Sampled { rows: 0 }),
                    command("/ip/address/set", CommandExercise::ProbedMutation { assertions: 1 }),
                    command(
                        "/system/script/environment/comment",
                        CommandExercise::CheckedNoOp { assertions: 0 },
                    ),
                    command(
                        "/system/script/environment/set",
                        CommandExercise::CheckedNoOp { assertions: 5 },
                    ),
                    command(
                        "/interface/pppoe-client/unset",
                        CommandExercise::CheckedRejection { assertions: 0 },
                    ),
                    command(
                        "/system/scheduler/unset",
                        CommandExercise::CheckedRejection { assertions: 4 },
                    ),
                ],
            }],
            ..SchemaAuditReport::default()
        };
        let (count, examples) = incomplete_command_coverage(&report);
        assert_eq!(count, 5);
        assert!(examples[0].contains("/ip/address/add"));
        assert!(examples.iter().any(|example| example.contains("/ip/address/reset")));
        assert!(examples.iter().any(|example| example.contains("/tool/monitor")));
        assert!(
            examples
                .iter()
                .any(|example| example.contains("/system/script/environment/comment"))
        );
        assert!(
            !examples
                .iter()
                .any(|example| example.contains("/system/script/environment/set"))
        );

        let mut cross_version = report;
        cross_version.inventories.push(CommandInventory {
            router: "older".to_owned(),
            router_os_version: "6.49.22".to_owned(),
            discovery: DiscoveryStatus::Reused,
            discovery_failures: Vec::new(),
            commands: Vec::new(),
        });
        let (count, examples) = incomplete_command_coverage(&cross_version);
        assert_eq!(
            count, 13,
            "missing software paths and unverified mutations must remain gaps across releases"
        );
        assert!(examples.iter().any(|example| example.contains("absent from inventory")));
        assert!(
            examples
                .iter()
                .all(|example| !example.contains("wifi") && !example.contains("/edit"))
        );
    }
}
