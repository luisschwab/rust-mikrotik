// SPDX-License-Identifier: MIT OR Apache-2.0

//! Incremental reusable menu contracts on one guest per catalog version.

use core::num::NonZeroUsize;
use core::str::FromStr;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use argh::FromArgs;
use mikrotik_audit::Error as AuditError;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::availability::AvailabilityStatistics;
use mikrotik_audit::schema_audit::availability::audit_availability_schema;
use mikrotik_audit::schema_audit::availability::audit_empty_get_schema;
use mikrotik_audit::schema_audit::availability::audit_empty_unset_schema;
use mikrotik_audit::schema_audit::availability::audit_finite_commands_schema;
use mikrotik_audit::schema_audit::availability::audit_missing_commands_schema;
use mikrotik_audit::schema_audit::availability::audit_missing_directories_schema;
use mikrotik_audit::schema_audit::availability::audit_root_values_schema;
use mikrotik_audit::schema_audit::checkpoint::Checkpoints;
use mikrotik_audit::schema_audit::checkpoint::atomic_write;
use mikrotik_audit::schema_audit::execution::GuestBudget;
use mikrotik_audit::schema_audit::execution::select_versions;
use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_audit::schema_audit::menu_batch::MenuBatchOptions;
use mikrotik_audit::schema_audit::menu_batch::MenuBatchStatistics;
use mikrotik_audit::schema_audit::menu_batch::MenuFamily;
use mikrotik_audit::schema_audit::menu_batch::audit_menu_batch_schema;
use mikrotik_audit::schema_audit::replay::enable_capture;
use mikrotik_common::logging::init_tracing;
use mikrotik_crawler::DEFAULT_WORKER_STACK_SIZE;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::ScenarioConfig;
use serde::Serialize;
use tokio::task::JoinSet;
use tracing::Level;

/// One explicit execution contract; a call cannot combine incompatible audit modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditMode {
    /// Typed configuration and state transitions.
    Menu,
    /// Finite availability checks, keeping argument traps unresolved.
    Availability,
    /// Fixed-input scalar root helpers.
    RootValues,
    /// Missing command/version pairs with invalid operands.
    MissingCommands,
    /// Fresh grouped parent-directory checks for missing command paths.
    MissingDirectories,
    /// Explicit absence checks for locally discovered finite commands.
    FiniteCommands,
    /// Exact empty property grammar checked against unchanged owned state.
    EmptyUnset,
    /// Advertised getters checked against an empty owned table.
    EmptyGet,
}

impl FromStr for AuditMode {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "menu" => Ok(Self::Menu),
            "availability" => Ok(Self::Availability),
            "root-values" => Ok(Self::RootValues),
            "missing-commands" => Ok(Self::MissingCommands),
            "missing-directories" => Ok(Self::MissingDirectories),
            "finite-commands" => Ok(Self::FiniteCommands),
            "empty-unset" => Ok(Self::EmptyUnset),
            "empty-get" => Ok(Self::EmptyGet),
            _ => Err(
                "expected menu, availability, root-values, missing-commands, missing-directories, finite-commands, empty-unset, or empty-get",
            ),
        }
    }
}

/// Run reusable operation families without repeatedly booting each fixture.
#[derive(FromArgs)]
struct Args {
    /// checkpoint directory; defaults to the output path with .checkpoints extension
    #[argh(option)]
    checkpoint_dir: Option<PathBuf>,
    /// ignore prior completion while retaining historical attempts
    #[argh(switch)]
    fresh: bool,
    /// opt-in sanitized response JSONL destination
    #[argh(option)]
    capture: Option<PathBuf>,
    /// explicit single-guest scenario TOML
    #[argh(option)]
    manifest: PathBuf,
    /// field-name-only report; per-version shards and metrics share its prefix
    #[argh(option)]
    output: PathBuf,
    /// saved report used to select unresolved operations on the same release
    #[argh(option)]
    prior: Option<PathBuf>,
    /// menu, availability, root-values, missing-commands, missing-directories, finite-commands, empty-unset, or
    /// empty-get audit
    #[argh(option, default = "AuditMode::Menu")]
    mode: AuditMode,
    /// override the release; repeat for a focused subset
    #[argh(option)]
    version: Vec<RouterOsVersion>,
    /// audit every release in the configured CHR catalog
    #[argh(switch)]
    catalog: bool,
    /// concurrent owned version guests, bounded to 1..=4
    #[argh(option, default = "2")]
    jobs: usize,
    /// concurrent independent menu sessions per guest, bounded to 1..=16
    #[argh(option, default = "2")]
    menu_jobs: usize,
    /// select a typed menu family; see `MenuFamily` for software interfaces and policy menus
    #[argh(option)]
    family: Vec<MenuFamily>,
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
    let args: Args = argh::from_env();
    let availability = args.mode != AuditMode::Menu;
    validate_arguments(&args, availability)?;
    let concurrency =
        NonZeroUsize::new(args.menu_jobs).ok_or_else(|| io::Error::other("menu jobs must be positive"))?;
    let mut options = MenuBatchOptions::new(concurrency);
    if !args.family.is_empty() {
        options = options.with_families(args.family);
    }
    if let Some(path) = &args.capture {
        enable_capture(path.clone())?;
    }
    let fixture = format!("{:?}:{options:?}", args.mode);
    let checkpoints = Checkpoints::for_manifest(
        &args.output,
        &args.manifest,
        &fixture,
        args.checkpoint_dir.clone(),
        args.fresh,
    )?
    .with_prior_report(args.prior.as_deref())?;
    options = options.with_checkpoints(checkpoints.clone());
    let template = ScenarioConfig::read(&args.manifest)?;
    if template.devices.len() != 1 || !template.links.is_empty() {
        return Err(io::Error::other("menu-batch manifest must contain one guest and no links").into());
    }
    let prior: Option<Arc<SchemaAuditReport>> = args
        .prior
        .map(|path| -> Result<_, Box<dyn Error>> { Ok(Arc::new(serde_json::from_slice(&fs::read(path)?)?)) })
        .transpose()?;
    let versions = select_versions(args.catalog, &args.version, template.devices[0].version);
    let mut seen = BTreeSet::new();
    let mut pending = versions
        .into_iter()
        .filter(|version| seen.insert(version.as_str()))
        .collect::<VecDeque<_>>();
    let mut workers = JoinSet::new();
    let budget = GuestBudget::default();
    let mut report = SchemaAuditReport::default();
    let mut statistics: Vec<Statistics> = Vec::new();
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    loop {
        while workers.len() < args.jobs {
            let Some(version) = pending.pop_front() else {
                break;
            };
            let mut config = template.clone();
            config.devices[0].version = version;
            let prior = prior.clone();
            let options = options.clone();
            let mode = args.mode;
            let permit = budget.acquire(1).await?;
            workers.spawn(async move {
                let _permit = permit;
                (version, Box::pin(run(config, prior, options, concurrency, mode)).await)
            });
        }
        let Some(completed) = workers.join_next().await else {
            break;
        };
        let (version, evidence) = completed?;
        match evidence {
            Ok((evidence, measurements)) => {
                checkpoints.save(version.as_str(), &fixture, &evidence)?;
                // Write an independent checkpoint before updating the small batch aggregate.
                fs::write(
                    args.output.with_extension(format!("{}.json", version.as_str())),
                    serde_json::to_vec(&evidence)?,
                )?;
                measurements.print();
                statistics.push(measurements);
                report.merge(evidence);
            }
            Err(error) => report.target_failures.push(checkpoints.save_failure(
                version.as_str(),
                &fixture,
                &template.devices[0].name,
                error.to_string(),
            )?),
        }
        statistics.sort_by(|left, right| left.version().cmp(right.version()));
        atomic_write(&args.output, &serde_json::to_vec(&report)?)?;
        fs::write(
            args.output.with_extension("metrics.json"),
            serde_json::to_vec_pretty(&statistics)?,
        )?;
    }
    atomic_write(&args.output, &serde_json::to_vec(&report)?)?;
    check_completion(&report, &statistics, &args.output, availability)?;
    Ok(())
}

/// Reject unbounded or ambiguous CLI selections before creating checkpoint storage.
fn validate_arguments(args: &Args, availability: bool) -> Result<(), Box<dyn Error>> {
    if args.jobs == 0
        || args.jobs > 4
        || args.menu_jobs == 0
        || args.menu_jobs > 16
        || args.catalog && !args.version.is_empty()
        || availability && (args.prior.is_none() || !args.family.is_empty())
        || availability && args.menu_jobs > 8
    {
        return Err(io::Error::other(
            "use bounded jobs, either --catalog or --version; availability requires --prior and no --family",
        )
        .into());
    }
    Ok(())
}

/// Validate fresh outcomes while retaining unresolved historical evidence.
fn check_completion(
    report: &SchemaAuditReport,
    statistics: &[Statistics],
    output: &Path,
    availability: bool,
) -> Result<(), Box<dyn Error>> {
    if availability {
        if !report.is_clean()
            || statistics
                .iter()
                .any(|stats| matches!(stats, Statistics::Availability(stats) if stats.failed > 0))
        {
            return Err(
                io::Error::other(format!("availability has fresh failures; inspect {}", output.display())).into(),
            );
        }
    } else {
        check_report(report, output)?;
    }
    Ok(())
}

/// Each mode retains its own measurements, without pretending availability is a fixture.
#[derive(Serialize)]
#[serde(untagged)]
enum Statistics {
    /// Checked menu operations and postconditions.
    Menu(MenuBatchStatistics),
    /// Finite candidate calls, including explicit absence and unresolved outcomes.
    Availability(AvailabilityStatistics),
}

impl Statistics {
    /// Exact release attached to the execution evidence.
    fn version(&self) -> &str {
        match self {
            Self::Menu(stats) => &stats.router_os_version,
            Self::Availability(stats) => &stats.router_os_version,
        }
    }

    /// Show mode-specific outcomes without printing configuration values.
    fn print(&self) {
        match self {
            Self::Menu(stats) => println!(
                "RouterOS {}: {} newly verified commands, {:.1}/minute; boot {:.1}s, probes {:.1}s, {} families",
                stats.router_os_version,
                stats.newly_verified_commands,
                stats.newly_verified_per_minute,
                stats.boot_ms / 1000.0,
                stats.probe_ms / 1000.0,
                stats.families.len()
            ),
            Self::Availability(stats) => println!(
                "RouterOS {}: {} availability probes, {} explicit unavailable, {} empty reads, {} checked rejections, {} failures in {:.1}s",
                stats.router_os_version,
                stats.probes,
                stats.unavailable,
                stats.empty_reads,
                stats.checked_rejections,
                stats.failed,
                stats.elapsed_ms / 1000.0
            ),
        }
    }
}

/// Select either checked fixtures or finite availability, sharing version scheduling/checkpoints.
async fn run(
    config: ScenarioConfig,
    prior: Option<Arc<SchemaAuditReport>>,
    options: MenuBatchOptions,
    concurrency: NonZeroUsize,
    mode: AuditMode,
) -> Result<(SchemaAuditReport, Statistics), AuditError> {
    if mode == AuditMode::Menu {
        let result = Box::pin(audit_menu_batch_schema(&config, prior.as_deref(), &options)).await?;
        Ok((result.report, Statistics::Menu(result.statistics)))
    } else {
        let prior = prior
            .as_deref()
            .ok_or_else(|| AuditError::Io(io::Error::other("availability needs a prior report")))?;
        let result = if mode == AuditMode::EmptyGet {
            Box::pin(audit_empty_get_schema(&config, prior, concurrency)).await?
        } else if mode == AuditMode::EmptyUnset {
            Box::pin(audit_empty_unset_schema(&config, prior, concurrency)).await?
        } else if mode == AuditMode::FiniteCommands {
            Box::pin(audit_finite_commands_schema(&config, prior, concurrency)).await?
        } else if mode == AuditMode::MissingCommands {
            Box::pin(audit_missing_commands_schema(&config, prior, concurrency)).await?
        } else if mode == AuditMode::MissingDirectories {
            Box::pin(audit_missing_directories_schema(&config, prior, concurrency)).await?
        } else if mode == AuditMode::RootValues {
            Box::pin(audit_root_values_schema(&config, prior, concurrency)).await?
        } else {
            Box::pin(audit_availability_schema(&config, prior, concurrency)).await?
        };
        Ok((result.report, Statistics::Availability(result.statistics)))
    }
}

/// Completed versions retain their checkpoints even when another endpoint fails.
fn check_report(report: &SchemaAuditReport, output: &Path) -> Result<(), Box<dyn Error>> {
    let failed = report
        .inventories
        .iter()
        .flat_map(|inventory| &inventory.commands)
        .any(|entry| {
            matches!(entry.exercise, CommandExercise::Failed(_))
                || !entry.argument_failures.is_empty()
                || !entry.property_failures.is_empty()
        });
    if !report.is_clean() || failed {
        return Err(io::Error::other(format!(
            "menu batch retains endpoint or postcondition failures; inspect {}\n{}",
            output.display(),
            report.format_problems()
        ))
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_mode_accepts_only_explicit_contracts() {
        for (wire, mode) in [
            ("menu", AuditMode::Menu),
            ("availability", AuditMode::Availability),
            ("root-values", AuditMode::RootValues),
            ("missing-commands", AuditMode::MissingCommands),
            ("missing-directories", AuditMode::MissingDirectories),
            ("finite-commands", AuditMode::FiniteCommands),
            ("empty-unset", AuditMode::EmptyUnset),
            ("empty-get", AuditMode::EmptyGet),
        ] {
            assert_eq!(wire.parse::<AuditMode>().unwrap(), mode);
        }
        assert!("all".parse::<AuditMode>().is_err());
        assert!("menu,availability".parse::<AuditMode>().is_err());
    }
    #[test]
    fn cli_accepts_focused_incremental_menu_batches() {
        let args = Args::from_args(
            &["audit_menu_batch"],
            &[
                "--manifest",
                "owned.toml",
                "--output",
                "batch.json",
                "--prior",
                "prior.json",
                "--version",
                "6.49.22",
                "--version",
                "7.24.5",
                "--family",
                "ip-pool",
                "--jobs",
                "1",
            ],
        )
        .unwrap();
        assert_eq!(args.version.len(), 2);
        assert_eq!(args.family, [MenuFamily::IpPool]);
        assert_eq!(args.jobs, 1);
        assert!(
            Args::from_args(
                &["audit_menu_batch"],
                &["--manifest", "a", "--output", "b", "--family", "unknown"]
            )
            .is_err()
        );
    }
}
