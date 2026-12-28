// SPDX-License-Identifier: MIT OR Apache-2.0

//! Focused native filesystem audits on fresh runner-owned disks across the catalog.

use std::collections::VecDeque;
use std::error::Error;
use std::io;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::checkpoint::Checkpoints;
use mikrotik_audit::schema_audit::checkpoint::atomic_write;
use mikrotik_audit::schema_audit::execution::GuestBudget;
use mikrotik_audit::schema_audit::execution::select_versions;
use mikrotik_audit::schema_audit::replay::capture_scope;
use mikrotik_audit::schema_audit::replay::enable_capture;
use mikrotik_audit::schema_audit::storage::OwnedStorageAuditOptions;
use mikrotik_audit::schema_audit::storage::OwnedStorageContract;
use mikrotik_audit::schema_audit::storage::audit_owned_storage_schema;
use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::service::DiskTestPattern;
use tokio::task::JoinSet;
use tracing::Level;

/// Preserve the complete workflow unless a focused contract is explicitly selected.
const DEFAULT_CONTRACT: OwnedStorageContract = OwnedStorageContract::All;

/// Random reads provide the baseline; sequential probes remain independently selectable.
const DEFAULT_PATTERN: DiskTestPattern = DiskTestPattern::Random;

/// Audit owned disks without collecting unrelated endpoints.
#[derive(FromArgs)]
struct Args {
    /// explicit single-router TOML with two distinct fresh disk capacities and no bootstrap
    #[argh(option)]
    manifest: PathBuf,
    /// field-name-only report destination
    #[argh(option)]
    output: PathBuf,
    /// opt-in sanitized native response capture
    #[argh(option)]
    capture: Option<PathBuf>,
    /// run every catalog release on fresh local media
    #[argh(switch)]
    catalog: bool,
    /// override the manifest version; repeat for a focused subset
    #[argh(option)]
    version: Vec<RouterOsVersion>,
    /// native read pattern; sequential failures remain independently reproducible
    #[argh(option, default = "DEFAULT_PATTERN")]
    pattern: DiskTestPattern,
    /// focused contract; trim and eject-scan omit unrelated benchmark work
    #[argh(option, default = "DEFAULT_CONTRACT")]
    contract: OwnedStorageContract,
    /// maximum simultaneous owned guests, bounded to 1..=4
    #[argh(option, default = "1")]
    jobs: usize,
    /// checkpoint directory; defaults to the output path with .checkpoints extension
    #[argh(option)]
    checkpoint_dir: Option<PathBuf>,
    /// retain historical attempts but ignore prior completed evidence
    #[argh(switch)]
    fresh: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    if !(1..=4).contains(&args.jobs) {
        return Err(io::Error::other("owned storage jobs must be 1..=4").into());
    }
    if args.catalog && !args.version.is_empty() {
        return Err(io::Error::other("select either --catalog or explicit --version entries").into());
    }
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    if let Some(path) = &args.capture {
        enable_capture(path.clone())?;
    }
    let report = audit_versions(&args).await?;
    atomic_write(&args.output, &serde_json::to_vec(&report)?)?;
    let problems = report.format_problems();
    if !problems.is_empty() {
        return Err(io::Error::other(problems).into());
    }
    Ok(())
}

/// Reuse only clean fingerprinted checkpoints; every new version owns fresh disks.
async fn audit_versions(args: &Args) -> Result<SchemaAuditReport, Box<dyn Error>> {
    let template = ScenarioConfig::read(&args.manifest)?;
    let default = template
        .devices
        .first()
        .ok_or_else(|| io::Error::other("storage manifest has no routers"))?
        .version;
    let mut pending: VecDeque<_> = select_versions(args.catalog, &args.version, default).into();
    let contract = format!("owned-storage-{}-{}-v2", args.contract.as_str(), args.pattern.as_str());
    let checkpoints = Checkpoints::for_manifest(
        &args.output,
        &args.manifest,
        &contract,
        args.checkpoint_dir.clone(),
        args.fresh,
    )?;
    let budget = GuestBudget::default();
    let mut report = SchemaAuditReport::default();
    let mut workers = JoinSet::new();
    loop {
        while workers.len() < args.jobs {
            let Some(version) = pending.pop_front() else {
                break;
            };
            if let Some(saved) = checkpoints.load(version.as_str(), &contract)? {
                println!("RouterOS {}: resumed completed storage contract", version.as_str());
                report.merge(saved);
                continue;
            }
            let mut config = template.clone();
            for guest in &mut config.devices {
                guest.version = version;
            }
            let permit = budget.acquire(1).await?;
            let worker_contract = contract.clone();
            let options = OwnedStorageAuditOptions::new(args.contract, args.pattern);
            workers.spawn(async move {
                let _permit = permit;
                (
                    version,
                    capture_scope(worker_contract, Box::pin(audit_owned_storage_schema(&config, options))).await,
                )
            });
        }
        let Some(completed) = workers.join_next().await else {
            break;
        };
        let (version, evidence) = completed.map_err(io::Error::other)?;
        match evidence {
            Ok(evidence) => {
                checkpoints.save(version.as_str(), &contract, &evidence)?;
                println!(
                    "RouterOS {}: {} storage commands, {} retained failures",
                    version.as_str(),
                    evidence
                        .inventories
                        .iter()
                        .map(|inventory| inventory.commands.len())
                        .sum::<usize>(),
                    evidence.target_failures.len()
                );
                report.merge(evidence);
            }
            Err(error) => report.target_failures.push(checkpoints.save_failure(
                version.as_str(),
                &contract,
                "owned-storage",
                error.to_string(),
            )?),
        }
        atomic_write(&args.output, &serde_json::to_vec(&report)?)?;
    }
    Ok(report)
}
