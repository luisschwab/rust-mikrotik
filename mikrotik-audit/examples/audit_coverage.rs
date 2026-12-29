// SPDX-License-Identifier: MIT OR Apache-2.0

//! One local scheduler for reusable menus, owned contracts, and peer contracts.

use core::num::NonZeroUsize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use argh::FromArgs;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::SchemaTargetFailure;
use mikrotik_audit::schema_audit::checkpoint::Checkpoints;
use mikrotik_audit::schema_audit::checkpoint::atomic_write;
use mikrotik_audit::schema_audit::execution::ExecutionMetrics;
use mikrotik_audit::schema_audit::execution::GuestBudget;
use mikrotik_audit::schema_audit::execution::MeasuredAudit;
use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_audit::schema_audit::menu_batch::MenuBatchOptions;
use mikrotik_audit::schema_audit::menu_batch::MenuFamily;
use mikrotik_audit::schema_audit::menu_batch::audit_menu_batch_schema;
use mikrotik_audit::schema_audit::owned_regressions::audit_owned_batch_measured;
use mikrotik_audit::schema_audit::peers::audit_peer_batch_measured;
use mikrotik_audit::schema_audit::replay::capture_scope;
use mikrotik_audit::schema_audit::replay::enable_capture;
use mikrotik_common::logging::init_tracing;
use mikrotik_crawler::DEFAULT_WORKER_STACK_SIZE;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::ScenarioConfig;
use serde::Serialize;
use serde::Serializer;
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::Level;

/// Develop on three controls, then select --catalog for independent release evidence.
#[derive(FromArgs)]
struct Args {
    /// explicit clean isolated guest manifest for menus and owned contracts
    #[argh(option)]
    owned_manifest: Option<PathBuf>,
    /// explicit linked peer manifest for DHCP, `PPPoE`, and diagnostics
    #[argh(option)]
    peer_manifest: Option<PathBuf>,
    /// metadata-only aggregate destination
    #[argh(option)]
    output: PathBuf,
    /// durable checkpoint directory; defaults beside output
    #[argh(option)]
    checkpoint_dir: Option<PathBuf>,
    /// ignore existing completion without deleting historical attempts
    #[argh(switch)]
    fresh: bool,
    /// audit all releases after the control releases
    #[argh(switch)]
    catalog: bool,
    /// exact release subset; otherwise uses the three control releases
    #[argh(option)]
    version: Vec<RouterOsVersion>,
    /// menu family; repeat to batch independent menus on one guest
    #[argh(option)]
    family: Vec<MenuFamily>,
    /// run the restored queue, PPP monitor and proxy batch
    #[argh(switch)]
    owned: bool,
    /// exact-version prior evidence for measuring genuinely new coverage
    #[argh(option)]
    prior: Option<PathBuf>,
    /// opt-in sanitized native response JSONL
    #[argh(option)]
    capture: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
/// One exact-version fixture allocation and initial gain estimate.
struct Work {
    #[serde(serialize_with = "serialize_version")]
    /// Exact guest release.
    version: RouterOsVersion,
    /// Selected executable contract group.
    fixture: String,
    /// Atomic guest-slot reservation.
    guests: u32,
    /// Initial checked-command estimate, used only for work ordering.
    expected_gain: usize,
}

/// Retain the workspace stack bound for deeply nested typed audit futures.
fn main() -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(DEFAULT_WORKER_STACK_SIZE)
        .build()?
        .block_on(run())
}

/// Execute the local bounded scheduler and materialize current evidence.
async fn run() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    let Inputs {
        owned,
        peers,
        checkpoints,
        prior,
        controls,
        mut pending,
    } = prepare(&args)?;
    let budget = GuestBudget::default();
    let mut tasks = JoinSet::new();
    let mut aggregate = SchemaAuditReport::default();
    let mut metrics = Vec::new();
    let mut durations = previous_durations(&args.output)?;
    let mut signatures: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut quarantined = BTreeSet::new();
    let mut deferred = Vec::new();
    let mut controls_finished = false;
    loop {
        pending.make_contiguous().sort_by(|left, right| {
            let left_control = !controls.contains(&left.version);
            let right_control = !controls.contains(&right.version);
            let rate = |work: &Work| {
                f64::from(u32::try_from(work.expected_gain).unwrap_or(u32::MAX))
                    / durations
                        .get(&work.fixture)
                        .copied()
                        .unwrap_or(f64::from(work.guests) * 30000.0)
            };
            left_control
                .cmp(&right_control)
                .then_with(|| rate(right).total_cmp(&rate(left)))
        });
        while tasks.len() < 4 {
            let Some(work) = pending.front() else {
                break;
            };
            // All controls finish before expanding the catalog.
            if !controls_finished && !controls.contains(&work.version) {
                if !tasks.is_empty() {
                    break;
                }
                controls_finished = true;
            }
            let work = pending
                .pop_front()
                .ok_or_else(|| io::Error::other("pending work missing"))?;
            if quarantined.contains(&work.fixture) {
                deferred.push(work);
                continue;
            }
            if try_resume(&work, &checkpoints, prior.as_deref(), &mut aggregate, &mut metrics)? {
                continue;
            }
            let permit = budget.acquire(work.guests).await?;
            let template = if work.fixture == "peers" {
                peers.as_ref()
            } else {
                owned.as_ref()
            }
            .ok_or_else(|| io::Error::other("selected fixture manifest missing"))?;
            let mut config = template.clone();
            for device in &mut config.devices {
                device.version = work.version;
            }
            let options =
                MenuBatchOptions::new(NonZeroUsize::new(2).ok_or_else(|| io::Error::other("invalid concurrency"))?)
                    .with_families(args.family.clone())
                    .with_checkpoints((*checkpoints).clone());
            let prior = prior.clone();
            tasks.spawn(execute_work(work, config, options, permit, prior));
        }
        let Some(completed) = tasks.join_next().await else {
            break;
        };
        let (work, report, mut measurement) = completed?;
        let checkpoint_started = Instant::now();
        checkpoints.save(work.version.as_str(), &work.fixture, &report)?;
        measurement.checkpoint_ms = checkpoint_started.elapsed().as_secs_f64() * 1000.0;
        if !measurement.complete && repeated_failure(&mut signatures, &work, &report) {
            quarantined.insert(work.fixture.clone());
        }
        show_measurement(&work, &measurement);
        durations.insert(work.fixture.clone(), measurement.total_ms.max(1.0));
        metrics.push(measurement);
        aggregate.merge(report);
        persist(&args.output, &aggregate, &metrics, &deferred)?;
    }
    persist(&args.output, &aggregate, &metrics, &deferred)?;
    if metrics.iter().any(|measurement| !measurement.complete) || !deferred.is_empty() {
        return Err(io::Error::other("unfinished contracts retained in checkpoints and deferred worklist").into());
    }
    Ok(())
}

/// Choose both `RouterOS` generations and the oldest/current cataloged v7 releases.
fn controls() -> Result<Vec<RouterOsVersion>, Box<dyn Error>> {
    let oldest_v7 = ROUTEROS_VERSIONS
        .iter()
        .rev()
        .find(|version| version.as_str().starts_with('7'))
        .ok_or_else(|| io::Error::other("v7 catalog missing"))?;
    let latest_v6 = ROUTEROS_VERSIONS
        .iter()
        .find(|version| version.as_str().starts_with('6'))
        .ok_or_else(|| io::Error::other("v6 catalog missing"))?;
    let latest_v7 = ROUTEROS_VERSIONS
        .iter()
        .find(|version| version.as_str().starts_with('7'))
        .ok_or_else(|| io::Error::other("v7 catalog missing"))?;
    Ok(vec![*latest_v6, *oldest_v7, *latest_v7])
}

/// Serialize the version wire spelling without changing the shared catalog type.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "Serde serialize_with requires a reference to the field"
)]
fn serialize_version<S: Serializer>(version: &RouterOsVersion, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(version.as_str())
}

/// Include command-local gaps that the general report formatter does not expose.
fn failure_signature(report: &SchemaAuditReport) -> String {
    let mut signature = report.format_problems();
    for inventory in &report.inventories {
        for entry in &inventory.commands {
            if matches!(
                entry.exercise,
                CommandExercise::Failed(_) | CommandExercise::NeedsFixture(_)
            ) || !entry.property_failures.is_empty()
                || !entry.argument_failures.is_empty()
            {
                signature.push_str(&format!(
                    "{}:{:?}:{:?}:{:?}\n",
                    entry.command, entry.exercise, entry.property_failures, entry.argument_failures
                ));
            }
        }
    }
    signature
}

/// Prepared manifests and immutable evidence inputs shared by all scheduled workers.
struct Inputs {
    /// Single-guest software fixture template.
    owned: Option<ScenarioConfig>,
    /// Linked peer fixture template.
    peers: Option<ScenarioConfig>,
    /// Source-scoped immutable checkpoint storage.
    checkpoints: Arc<Checkpoints>,
    /// Exact-version prior evidence used for incremental selection and metrics.
    prior: Option<Arc<SchemaAuditReport>>,
    /// Releases that must finish before catalog expansion.
    controls: Vec<RouterOsVersion>,
    /// Every selected exact-version contract, including unresolved work.
    pending: VecDeque<Work>,
}

/// Validate fixture selection and prepare manifests, fingerprints, and work before booting guests.
fn prepare(args: &Args) -> Result<Inputs, Box<dyn Error>> {
    if args.catalog && !args.version.is_empty()
        || (args.owned || !args.family.is_empty()) && args.owned_manifest.is_none()
        || args.peer_manifest.is_none() && !args.owned && args.family.is_empty()
    {
        return Err(
            io::Error::other("select fixtures with their explicit manifests; choose --catalog or --version").into(),
        );
    }
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    if let Some(path) = &args.capture {
        enable_capture(path.clone())?;
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| io::Error::other("workspace missing"))?;
    let mut inputs = serde_json::to_vec(&args.family)?;
    inputs.push(u8::from(args.owned));
    let owned = args.owned_manifest.as_ref().map(ScenarioConfig::read).transpose()?;
    let peers = args.peer_manifest.as_ref().map(ScenarioConfig::read).transpose()?;
    for path in [&args.owned_manifest, &args.peer_manifest].into_iter().flatten() {
        inputs.extend(fs::read(path)?);
    }
    let checkpoints = Arc::new(
        Checkpoints::new(
            args.checkpoint_dir
                .clone()
                .unwrap_or_else(|| args.output.with_extension("checkpoints")),
            workspace,
            &inputs,
            args.fresh,
        )?
        .with_prior_report(args.prior.as_deref())?,
    );
    let prior: Option<Arc<SchemaAuditReport>> = args
        .prior
        .as_ref()
        .map(|path| -> Result<_, Box<dyn Error>> { Ok(Arc::new(serde_json::from_slice(&fs::read(path)?)?)) })
        .transpose()?;
    let controls = controls()?;
    let mut versions = if args.catalog {
        ROUTEROS_VERSIONS.to_vec()
    } else if args.version.is_empty() {
        controls.clone()
    } else {
        args.version.clone()
    };
    let mut seen = BTreeSet::new();
    versions.retain(|version| seen.insert(*version));
    versions.sort_by_key(|version| !controls.contains(version));
    let mut pending = VecDeque::new();
    for version in versions {
        let mut fixtures = Vec::new();
        if !args.family.is_empty() {
            fixtures.push(Work {
                version,
                fixture: "menus".into(),
                guests: 1,
                expected_gain: args.family.iter().map(|family| family.operations().len()).sum(),
            });
        }
        if args.owned {
            fixtures.push(Work {
                version,
                fixture: "owned".into(),
                guests: 1,
                expected_gain: 25,
            });
        }
        if peers.is_some() {
            fixtures.push(Work {
                version,
                fixture: "peers".into(),
                guests: 2,
                expected_gain: 40,
            });
        }
        fixtures.sort_by_key(|work| core::cmp::Reverse(work.expected_gain / work.guests as usize));
        pending.extend(fixtures);
    }
    Ok(Inputs {
        owned,
        peers,
        checkpoints,
        prior,
        controls,
        pending,
    })
}

/// Use historical timing solely for scheduling estimates, never for coverage credit.
fn previous_durations(output: &Path) -> Result<BTreeMap<String, f64>, Box<dyn Error>> {
    let mut durations: BTreeMap<String, f64> = BTreeMap::new();
    if output.with_extension("metrics.json").exists() {
        match serde_json::from_slice::<Vec<ExecutionMetrics>>(&fs::read(output.with_extension("metrics.json"))?) {
            Ok(previous) => {
                for measurement in previous
                    .into_iter()
                    .filter(|measurement| !measurement.resumed && measurement.total_ms > 0.0)
                {
                    durations.insert(measurement.fixture, measurement.total_ms);
                }
            }
            Err(error) => tracing::warn!(%error, "prior timing file is invalid; using initial work estimates"),
        }
    }
    Ok(durations)
}

/// Execute a worker while retaining its complete guest allocation through scenario cleanup.
async fn execute_work(
    work: Work,
    config: ScenarioConfig,
    options: MenuBatchOptions,
    permit: OwnedSemaphorePermit,
    prior: Option<Arc<SchemaAuditReport>>,
) -> (Work, SchemaAuditReport, ExecutionMetrics) {
    let _permit = permit;
    let started = Instant::now();
    let result = capture_scope(work.fixture.clone(), async {
        match work.fixture.as_str() {
            "menus" => Box::pin(audit_menu_batch_schema(&config, prior.as_deref(), &options))
                .await
                .map(|result| MeasuredAudit {
                    report: result.report,
                    resumed_evidence: result.resumed_evidence,
                    boot_ms: result.statistics.boot_ms,
                    setup_ms: 0.0,
                    probe_ms: result.statistics.probe_ms,
                    cleanup_ms: 0.0,
                }),
            "owned" => Box::pin(audit_owned_batch_measured(&config)).await,
            _ => Box::pin(audit_peer_batch_measured(&config)).await,
        }
    })
    .await;
    let mut comparison = prior.as_deref().cloned().unwrap_or_default();
    if let Ok(measured) = &result {
        comparison.merge(measured.resumed_evidence.clone());
    }
    let resumed = result
        .as_ref()
        .is_ok_and(|measured| measured.boot_ms == 0.0 && !measured.resumed_evidence.inventories.is_empty());
    let already_satisfied = work.fixture == "menus"
        && prior.is_some()
        && result.as_ref().is_ok_and(|measured| {
            measured.boot_ms == 0.0 && measured.report.is_clean() && measured.report.inventories.is_empty()
        });
    let phases = result
        .as_ref()
        .ok()
        .map(|result| (result.boot_ms, result.setup_ms, result.probe_ms, result.cleanup_ms));
    let report = result.map_or_else(
        |error| SchemaAuditReport {
            target_failures: vec![SchemaTargetFailure {
                router_os_version: work.version.as_str().into(),
                router: work.fixture.clone(),
                message: error.to_string(),
            }],
            ..SchemaAuditReport::default()
        },
        |result| result.report,
    );
    let mut measurement = ExecutionMetrics::new(
        work.version.as_str(),
        &work.fixture,
        work.guests,
        started.elapsed(),
        &report,
        Some(&comparison),
        resumed || already_satisfied,
    );
    // A successful empty incremental selection proves no work remains; it
    // contributes no execution inventory or new command/field evidence.
    measurement.complete |= already_satisfied;
    if let Some((boot, setup, probe, cleanup)) = phases {
        measurement.boot_ms = Some(boot);
        measurement.setup_ms = Some(setup);
        measurement.probe_ms = Some(probe);
        measurement.cleanup_ms = Some(cleanup);
        if work.fixture == "menus" {
            // Menu setup is included in boot, and cleanup in probes.
            measurement.setup_ms = None;
            measurement.cleanup_ms = None;
        }
    }
    (work, report, measurement)
}

/// Materialize current evidence, timings, and unresolved work atomically.
fn persist(
    output: &Path,
    report: &SchemaAuditReport,
    metrics: &[ExecutionMetrics],
    deferred: &[Work],
) -> Result<(), Box<dyn Error>> {
    atomic_write(output, &serde_json::to_vec(report)?)?;
    atomic_write(
        &output.with_extension("metrics.json"),
        &serde_json::to_vec_pretty(metrics)?,
    )?;
    atomic_write(
        &output.with_extension("deferred.json"),
        &serde_json::to_vec_pretty(deferred)?,
    )?;
    Ok(())
}

/// Show useful gains and completion without printing fixture values.
fn show_measurement(work: &Work, measurement: &ExecutionMetrics) {
    println!(
        "{} {}: {:.1}s, {} new entries, {} new fields, complete={}",
        work.version.as_str(),
        work.fixture,
        measurement.total_ms / 1000.0,
        measurement.newly_verified_entries,
        measurement.newly_exercised_fields,
        measurement.complete
    );
}

/// Quarantine a contract only after the same failure occurs on two distinct releases.
fn repeated_failure(
    signatures: &mut BTreeMap<(String, String), BTreeSet<String>>,
    work: &Work,
    report: &SchemaAuditReport,
) -> bool {
    let signature = failure_signature(report).replace(work.version.as_str(), "<version>");
    let releases = signatures.entry((work.fixture.clone(), signature)).or_default();
    releases.insert(work.version.as_str().to_owned());
    releases.len() >= 2
}

/// Resume a completed exact-version contract without reserving or booting guests.
fn try_resume(
    work: &Work,
    checkpoints: &Checkpoints,
    prior: Option<&SchemaAuditReport>,
    aggregate: &mut SchemaAuditReport,
    metrics: &mut Vec<ExecutionMetrics>,
) -> io::Result<bool> {
    if work.fixture == "menus" {
        return Ok(false);
    }
    let started = Instant::now();
    if let Some(report) = checkpoints.load(work.version.as_str(), &work.fixture)? {
        let mut measurement = ExecutionMetrics::new(
            work.version.as_str(),
            &work.fixture,
            work.guests,
            started.elapsed(),
            &report,
            prior,
            true,
        );
        measurement.checkpoint_ms = measurement.total_ms;
        metrics.push(measurement);
        aggregate.merge(report);
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use mikrotik_audit::schema_audit::inventory::CommandCoverage;
    use mikrotik_audit::schema_audit::inventory::CommandInventory;
    use mikrotik_audit::schema_audit::inventory::DiscoveryStatus;

    use super::*;

    #[test]
    fn controls_include_both_generations_and_the_oldest_cataloged_v7() {
        let controls = controls().unwrap();
        assert_eq!(
            controls.iter().map(|version| version.as_str()).collect::<Vec<_>>(),
            vec!["6.49.24", "7.20.7", "7.25.3"]
        );
    }

    #[tokio::test]
    async fn satisfied_incremental_selection_finishes_without_execution_credit() {
        let config = ScenarioConfig::default();
        let version = config.devices[0].version;
        let family = MenuFamily::IpPool;
        let commands = family
            .operations()
            .iter()
            .map(|operation| {
                serde_json::from_value(serde_json::json!({
                    "command": format!("{}/{operation}", family.menu()), "origin": "Fixture",
                    "assertions": 1, "arguments": [], "readable_properties": [], "model": null,
                    "modeled_fields": [], "observed_fields": [], "unmodeled_properties": [],
                    "unobserved_model_fields": [], "exercise": { "CheckedNoOp": { "assertions": 1 } }
                }))
                .unwrap()
            })
            .collect();
        let prior = SchemaAuditReport {
            inventories: vec![CommandInventory {
                router: config.devices[0].name.clone(),
                router_os_version: version.as_str().into(),
                discovery: DiscoveryStatus::Unsupported,
                discovery_failures: vec![],
                commands,
            }],
            ..SchemaAuditReport::default()
        };
        let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([family]);
        let work = Work {
            version,
            fixture: "menus".into(),
            guests: 1,
            expected_gain: 0,
        };
        let permit = GuestBudget::default().acquire(1).await.unwrap();
        let (_, report, measurement) =
            Box::pin(execute_work(work, config, options, permit, Some(Arc::new(prior)))).await;
        assert!(report.inventories.is_empty());
        assert!(measurement.complete);
        assert!(measurement.resumed);
        assert_eq!(measurement.boot_ms, Some(0.0));
        assert_eq!(measurement.newly_verified_entries, 0);
        assert_eq!(measurement.newly_exercised_fields, 0);
    }

    #[test]
    fn unresolved_commands_produce_distinct_failure_groups() {
        let report = |path: &str| {
            let command: CommandCoverage = serde_json::from_value(serde_json::json!({
                "command": path, "origin": "Fixture", "arguments": [], "readable_properties": [],
                "model": null, "modeled_fields": [], "observed_fields": [], "unmodeled_properties": [],
                "unobserved_model_fields": [], "exercise": { "NeedsFixture": "Configuration" }
            }))
            .unwrap();
            SchemaAuditReport {
                inventories: vec![CommandInventory {
                    router: "owned".into(),
                    router_os_version: "7.24.5".into(),
                    discovery: DiscoveryStatus::Unsupported,
                    discovery_failures: vec![],
                    commands: vec![command],
                }],
                ..SchemaAuditReport::default()
            }
        };
        assert!(!failure_signature(&report("/owned/a")).is_empty());
        assert_ne!(
            failure_signature(&report("/owned/a")),
            failure_signature(&report("/owned/b"))
        );
    }
}
