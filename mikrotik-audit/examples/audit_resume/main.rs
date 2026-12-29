// SPDX-License-Identifier: MIT OR Apache-2.0

//! Resume focused local CHR contracts against a known full-inventory aggregate.
mod matrix;
mod progress;
#[cfg(test)]
mod tests;

use std::fs;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use argh::FromArgs;
use matrix::Plan;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::checkpoint::Checkpoints;
use mikrotik_audit::schema_audit::checkpoint::atomic_write;
use mikrotik_audit::schema_audit::checkpoint::complete;
use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_audit::schema_audit::inventory::CommandFailureKind;
use mikrotik_audit::schema_audit::replay::read_captures;
use mikrotik_audit::schema_audit::replay::replay;
use serde::Serialize;

/// Plan or run uncovered contracts on isolated local CHRs.
#[derive(FromArgs)]
struct Args {
    /// immutable starting aggregate
    #[argh(option)]
    base: PathBuf,
    /// local attempt history and derived reports
    #[argh(option)]
    state: PathBuf,
    /// write the gap report without booting any guests
    #[argh(switch)]
    plan: bool,
    /// also refresh the Markdown table in plan-only mode
    #[argh(switch)]
    update_progress: bool,
    /// maximum concurrent single-guest workers (1 to 16)
    #[argh(option, default = "4")]
    jobs: usize,
    /// restrict execution to one registered fixture
    #[argh(option)]
    fixture: Option<String>,
    /// restrict execution to one release
    #[argh(option)]
    version: Option<String>,
}

/// Disposable single-device configuration used by every registered contract.
const MANIFEST: &str = "mikrotik-qemu-runner/scenarios/menu-batch.toml";

/// Mapping between the worker CLI and its native command evidence.
#[derive(Serialize)]
struct Contract {
    /// Worker CLI mode.
    mode: &'static str,
    /// Capture tag emitted by the worker.
    scope: &'static str,
    /// Required native commands.
    paths: &'static [&'static str],
}

/// Register only isolated contracts whose successful report covers the exact listed paths.
const CONTRACTS: &[Contract] = &[
    Contract {
        mode: "wireguard-exchange",
        scope: "owned:WireguardExchange",
        paths: &["/interface/wireguard/wg-import", "/interface/wireguard/wg-export"],
    },
    Contract {
        mode: "user-keys",
        scope: "owned:UserKeys",
        paths: &[
            "/user/expire-password",
            "/user/ssh-keys/import",
            "/user/ssh-keys/remove",
            "/user/ssh-keys/private/import",
            "/user/ssh-keys/private/remove",
        ],
    },
    Contract {
        mode: "ssh-host-keys",
        scope: "owned:SshHostKeys",
        paths: &[
            "/ip/ssh/export-host-key",
            "/ip/ssh/import-host-key",
            "/ip/ssh/regenerate-host-key",
        ],
    },
    Contract {
        mode: "backup",
        scope: "owned:Backup",
        paths: &["/system/backup/save", "/system/backup/load"],
    },
];

/// One independently retryable guest.
#[derive(Clone, Copy, Serialize)]
struct Job {
    /// Exact catalog release.
    version: &'static str,
    /// Owned fixture required for the gap.
    contract: &'static Contract,
}

impl Job {
    /// Stable filename prefix for this release and fixture.
    fn name(self) -> String {
        format!("{}-{}", self.version, self.contract.mode)
    }

    /// Verify the same fixture and version, including cleanup, before promoting any rows.
    fn validate(self, dir: &Path) -> io::Result<SchemaAuditReport> {
        let mut report: SchemaAuditReport =
            serde_json::from_slice(&fs::read(dir.join("report.json"))?).map_err(io::Error::other)?;
        let [inventory] = report.inventories.as_slice() else {
            return Err(io::Error::other("expected one native inventory"));
        };
        if !complete(&report, self.version)
            || inventory.commands.len() != self.contract.paths.len()
            || !self
                .contract
                .paths
                .iter()
                .all(|path| inventory.commands.iter().any(|c| c.command == *path))
        {
            return Err(io::Error::other("incomplete native contract"));
        }
        let mut all_absent = true;
        for entry in &inventory.commands {
            match &entry.exercise {
                CommandExercise::ProbedMutation { assertions: 1.. } => all_absent = false,
                CommandExercise::Unavailable(reason)
                    if reason.kind == CommandFailureKind::Unsupported && reason.command == entry.command => {}
                _ => return Err(io::Error::other("expected asserted mutation or confirmed absence")),
            }
        }
        let rows = read_captures(&dir.join("capture.jsonl"))?;
        if rows
            .iter()
            .any(|row| row.router_os_version != self.version || row.fixture != self.contract.scope)
            || (rows.is_empty() && (!all_absent || !report.observations.is_empty()))
        {
            return Err(io::Error::other("missing or unrelated response capture"));
        }
        // The replay registry deliberately excludes binary file listings. Preserve native metadata
        // in the attempt, but do not credit those fields in the replay-verified aggregate.
        report.observations.retain(|row| row.command != "/file/print");
        let strict = replay(&rows);
        if !strict.failures.is_empty()
            || strict.passed_rows != rows.len()
            || report.observations.iter().any(|row| {
                !strict.observations.iter().any(|proof| {
                    proof.command == row.command
                        && proof.model == row.model
                        && row.observed_fields.is_subset(&proof.observed_fields)
                })
            })
        {
            return Err(io::Error::other(
                "strict replay did not substantiate the native observations",
            ));
        }
        Ok(report)
    }

    /// One process per guest isolates the process-wide capture sink. Attempts are never overwritten.
    fn run(self, root: &Path) -> io::Result<(PathBuf, SchemaAuditReport)> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let dir = root.join(format!("{}-{stamp}", self.name()));
        fs::create_dir(&dir)?;
        let log = fs::File::create(dir.join("worker.log"))?;
        let worker =
            std::env::current_exe()?.with_file_name(format!("audit_owned_regressions{}", std::env::consts::EXE_SUFFIX));
        let status = Command::new(worker)
            .args([
                "--manifest",
                MANIFEST,
                "--mode",
                self.contract.mode,
                "--version",
                self.version,
                "--jobs",
                "1",
            ])
            .arg("--capture")
            .arg(dir.join("capture.jsonl"))
            .arg("--output")
            .arg(dir.join("report.json"))
            .stdout(log.try_clone()?)
            .stderr(log)
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!("worker exited {status}")));
        }
        let report = self.validate(&dir)?;
        Ok((dir, report))
    }
}

/// Materialize both the summary and exact path list, even when no fixture can close a gap.
fn publish(args: &Args, report: &SchemaAuditReport) -> io::Result<Plan> {
    let mut plan = Plan::build(report)?;
    if let Some(version) = &args.version {
        if !plan.gaps.contains_key(version) {
            return Err(io::Error::other("version needs a complete base inventory"));
        }
        plan.jobs.retain(|job| job.version == version);
    }
    if let Some(mode) = &args.fixture {
        if !CONTRACTS.iter().any(|contract| contract.mode == mode) {
            return Err(io::Error::other("unknown fixture"));
        }
        plan.jobs.retain(|job| job.contract.mode == mode);
    }
    atomic_write(
        &args.state.join("progress.json"),
        &serde_json::to_vec_pretty(&plan).map_err(io::Error::other)?,
    )?;
    if !args.plan || args.update_progress {
        progress::update(&plan)?;
    }
    let counts = &plan.counts;
    let resolved = counts.verified + counts.unavailable;
    println!(
        "{} inventories, {} pending | {resolved}/{} ({}) | {} open ({} missing) | {}/{} fields | {} scheduled",
        plan.inventories,
        plan.pending_inventories.len(),
        counts.total,
        counts.percent(),
        counts.open,
        counts.missing,
        plan.observed_fields,
        plan.modeled_fields,
        plan.jobs.len()
    );
    for job in &plan.jobs {
        println!("  {} {}", job.version, job.contract.mode);
    }
    Ok(plan)
}

/// Commit successful fixtures in completion order so a slow guest cannot delay other updates.
/// Only the coordinator writes checkpoints and progress files.
fn run_batch<T: Send>(
    batch: &[Job],
    run: impl Fn(Job) -> io::Result<T> + Sync,
    mut accept: impl FnMut(Job, T) -> io::Result<()>,
) -> io::Result<usize> {
    thread::scope(|scope| {
        let (sender, results) = mpsc::channel();
        let run = &run;
        for &job in batch {
            let sender = sender.clone();
            scope.spawn(move || {
                // The receiver closes early only when the coordinator cannot commit a result.
                let _ = sender.send((job, run(job)));
            });
        }
        drop(sender);
        let mut failed = 0;
        for (job, result) in results {
            match result {
                Ok(delta) => accept(job, delta)?,
                Err(error) => {
                    failed += 1;
                    eprintln!("{} failed: {error}", job.name());
                }
            }
        }
        Ok(failed)
    })
}

/// Rebuild coverage from the immutable base and validated checkpoints.
fn main() -> io::Result<()> {
    let args: Args = argh::from_env();
    if !(1..=16).contains(&args.jobs) {
        return Err(io::Error::other("choose 1 to 16 jobs"));
    }
    fs::create_dir_all(&args.state)?;
    let lock = fs::File::create(args.state.join("resume.lock"))?;
    lock.try_lock()
        .map_err(|_| io::Error::other("another coordinator owns this state directory"))?;
    let mut report: SchemaAuditReport = serde_json::from_slice(&fs::read(&args.base)?).map_err(io::Error::other)?;
    let initial = Plan::build(&report)?;
    let checkpoints = Checkpoints::for_manifest(
        &args.state.join("aggregate.json"),
        Path::new(MANIFEST),
        "resume",
        None,
        false,
    )?
    .with_prior_report(Some(&args.base))?;
    // Only a committed attempt can suppress work. Recheck its original capture with today's decoder.
    for job in initial.jobs {
        let pointer = args.state.join(format!("{}.accepted", job.name()));
        if let Some(saved) = checkpoints.load(job.version, job.contract.mode)? {
            let dir = args.state.join(fs::read_to_string(pointer)?);
            let verified = job.validate(&dir)?;
            if saved != verified {
                return Err(io::Error::other("checkpoint differs from native report"));
            }
            matrix::merge(&mut report, verified)?;
        }
    }
    let plan = publish(&args, &report)?;
    if args.plan {
        return Ok(());
    }
    let mut failed = 0;
    for batch in plan.jobs.chunks(args.jobs) {
        failed += run_batch(
            batch,
            |job| job.run(&args.state),
            |job, (dir, delta)| {
                matrix::merge(&mut report, delta.clone())?;
                let name = dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| io::Error::other("invalid attempt name"))?;
                atomic_write(&args.state.join(format!("{}.accepted", job.name())), name.as_bytes())?;
                checkpoints.save(job.version, job.contract.mode, &delta)?;
                println!("Verified {}", job.name());
                publish(&args, &report)?;
                Ok(())
            },
        )?;
    }
    atomic_write(
        &args.state.join("aggregate.json"),
        &serde_json::to_vec(&report).map_err(io::Error::other)?,
    )?;
    if failed > 0 {
        return Err(io::Error::other(format!("{failed} failed contracts remain pending")));
    }
    Ok(())
}
