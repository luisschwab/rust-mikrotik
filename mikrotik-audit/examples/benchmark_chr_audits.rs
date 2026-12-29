// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compare isolated CHR fixtures with restored guest reuse on identical releases.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::env;
use std::env::consts::EXE_SUFFIX;
use std::error::Error;
use std::fs;
use std::fs::File;
use std::io;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Instant;

use argh::FromArgs;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::checkpoint::atomic_write;
use mikrotik_audit::schema_audit::execution::FixtureKind;
use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_qemu_runner::RouterOsVersion;
use serde::Serialize;
use xshell::Shell;
use xshell::cmd;

/// Default location for per-run reports, logs and summaries.
const DEFAULT_OUTPUT_DIR: &str = "/tmp/chr-audit-speed-benchmark";

/// Control releases used when the caller selects no subset.
const DEFAULT_VERSIONS: [RouterOsVersion; 3] = [
    RouterOsVersion::V6_49_22,
    RouterOsVersion::V7_20_7,
    RouterOsVersion::V7_24_5,
];

/// Compare isolated and reused CHR audits on the same releases.
#[derive(FromArgs)]
struct Args {
    /// select one release, repeat to benchmark a subset
    #[argh(option)]
    version: Vec<RouterOsVersion>,
    /// destination for reports and logs (default /tmp/chr-audit-speed-benchmark)
    #[argh(option, default = "PathBuf::from(DEFAULT_OUTPUT_DIR)")]
    output_dir: PathBuf,
}

impl Args {
    /// Keep the historical control order unless explicit releases are supplied.
    fn versions(&self) -> &[RouterOsVersion] {
        if self.version.is_empty() {
            &DEFAULT_VERSIONS
        } else {
            &self.version
        }
    }
}

/// Comparable evidence independent of elapsed time and guest identity changes.
#[derive(Default, Serialize)]
struct Evidence {
    /// Unique version, router and command combinations.
    command_keys: BTreeSet<String>,
    /// Command keys backed by at least one assertion.
    asserted_commands: BTreeSet<String>,
    /// Release, persisted model identifier and observed modeled field.
    modeled_fields: BTreeSet<(String, String, String)>,
}

impl Evidence {
    /// Extract contract evidence and check fixture failures independently of process status.
    fn collect(report: &SchemaAuditReport) -> (Self, bool) {
        let mut evidence = Self::default();
        let mut clean = !report.inventories.is_empty()
            && report.decode_failures.is_empty()
            && report.coverage_failures.is_empty()
            && report.target_failures.is_empty();
        // A later inventory can supersede a command from an earlier probe.
        let mut entries = BTreeMap::new();
        for inventory in &report.inventories {
            for entry in &inventory.commands {
                let key = format!("{}|{}|{}", inventory.router_os_version, inventory.router, entry.command);
                entries.insert(key, entry);
            }
        }
        for (key, entry) in entries {
            clean &= entry.property_failures.is_empty()
                && entry.argument_failures.is_empty()
                && !matches!(
                    entry.exercise,
                    CommandExercise::Failed(_) | CommandExercise::NeedsFixture(_)
                );
            if entry.assertions > 0 {
                evidence.asserted_commands.insert(key.clone());
            }
            evidence.command_keys.insert(key);
        }
        for row in &report.observations {
            clean &= row.ignored_fields.is_empty();
            for field in row.observed_fields.intersection(&row.modeled_fields) {
                evidence.modeled_fields.insert((
                    row.router_os_version.clone(),
                    row.model_id().to_owned(),
                    field.clone(),
                ));
            }
        }
        (evidence, clean)
    }

    /// Accumulate the union of isolated controls.
    fn extend(&mut self, other: &Self) {
        self.command_keys.extend(other.command_keys.iter().cloned());
        self.asserted_commands.extend(other.asserted_commands.iter().cloned());
        self.modeled_fields.extend(other.modeled_fields.iter().cloned());
    }

    /// Require identical commands and assertions while allowing additional modeled fields.
    fn compare(&self, actual: &Self) -> io::Result<()> {
        if self.command_keys != actual.command_keys {
            return Err(io::Error::other(format!(
                "command mismatch: missing {:?}, extra {:?}",
                self.command_keys.difference(&actual.command_keys).collect::<Vec<_>>(),
                actual.command_keys.difference(&self.command_keys).collect::<Vec<_>>()
            )));
        }
        if self.asserted_commands != actual.asserted_commands {
            return Err(io::Error::other("asserted commands differ"));
        }
        if !self.modeled_fields.is_subset(&actual.modeled_fields) {
            return Err(io::Error::other("reused fixture lost modeled fields"));
        }
        Ok(())
    }
}

/// One entry in `results.json`, including failed runs.
#[derive(Serialize)]
struct Run {
    /// Fixture group label.
    kind: &'static str,
    /// Exact release selected for this run.
    version: &'static str,
    /// Isolated operation or the combined reuse contract.
    mode: &'static str,
    /// Wall time of the child process, including guest startup and cleanup.
    seconds: f64,
    /// Process exit code or negative terminating signal on Unix.
    returncode: i32,
    /// Whether the process succeeded with complete fixture evidence.
    clean: bool,
    /// Command and field evidence from the report.
    #[serde(flatten)]
    evidence: Evidence,
}

/// One successful comparison in `comparisons.json`.
#[derive(Serialize)]
struct Comparison {
    /// Fixture group shared by both measurements.
    kind: &'static str,
    /// Exact release of both measurements.
    version: &'static str,
    /// Sum of the isolated run times for this group.
    isolated_seconds: f64,
    /// Time for one restored reuse group.
    reused_seconds: f64,
    /// Ratio of isolated time to reuse time.
    speedup: f64,
    /// Whether the command sets matched exactly.
    same_command_contracts: bool,
    /// Whether assertion-backed command sets matched exactly.
    same_asserted_commands: bool,
    /// Whether the reuse group covered every modeled field from the controls.
    preserved_modeled_fields: bool,
    /// Number of distinct command keys in the matched reports.
    command_version_router_entries: usize,
}

/// Publish a complete JSON array after each measurement so interruptions retain progress.
fn save(path: &Path, records: &[impl Serialize]) -> io::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(records).map_err(io::Error::other)?;
    bytes.push(b'\n');
    atomic_write(path, &bytes)
}

/// Keep the original benchmark's process status convention.
fn returncode(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(signal) = status.signal() {
        return -signal;
    }
    status.code().unwrap_or(1)
}

/// Sequential benchmark runner with shared output history.
struct Benchmark {
    /// Directory for the per-run reports and summary files.
    output_dir: PathBuf,
    /// Process context rooted at the workspace.
    shell: Shell,
    /// Completed runs in execution order.
    results: Vec<Run>,
}

impl Benchmark {
    /// Time one fresh fixture and publish its evidence before enforcing success.
    fn run(&mut self, kind: FixtureKind, version: RouterOsVersion, mode: &'static str) -> io::Result<&Run> {
        let (kind, example, manifest) = match kind {
            FixtureKind::Owned => (
                "owned",
                "audit_owned_regressions",
                "mikrotik-qemu-runner/scenarios/coverage-owned.toml",
            ),
            FixtureKind::Peer => (
                "peers",
                "audit_throughput_peers",
                "mikrotik-qemu-runner/scenarios/throughput-peers.toml",
            ),
        };
        let binary = env::current_exe()?.with_file_name(format!("{example}{EXE_SUFFIX}"));
        let version = version.as_str();
        let stem = format!("{kind}-{version}-{mode}");
        let output = &self.output_dir;
        let report = output.join(format!("{stem}.json"));
        let log = output.join(format!("{stem}.log"));
        // Never credit an earlier run when this process fails to publish a report.
        if report.try_exists()? {
            fs::remove_file(&report)?;
        }
        let file = File::create(&log)?;
        let mut command = cmd!(
            self.shell,
            "{binary} --manifest {manifest} --version {version} --mode {mode} --jobs 1 --fresh --output {report}"
        )
        .to_command();
        command.stdout(file.try_clone()?).stderr(file);
        let start = Instant::now();
        let status = command
            .status()
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", binary.display())))?;
        let seconds = start.elapsed().as_secs_f64();
        let data = match fs::read(&report) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| io::Error::other(format!("{}: {error}", report.display())))?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => SchemaAuditReport::default(),
            Err(error) => return Err(error),
        };
        let (evidence, valid) = Evidence::collect(&data);
        let clean = status.success() && valid;
        self.results.push(Run {
            kind,
            version,
            mode,
            seconds,
            returncode: returncode(status),
            clean,
            evidence,
        });
        save(&output.join("results.json"), &self.results)?;
        println!("{stem}: {seconds:.2}s clean={clean}");
        io::stdout().flush()?;
        if !clean {
            return Err(io::Error::other(format!("fixture failed; inspect {}", log.display())));
        }
        Ok(self.results.last().expect("the current run was just appended"))
    }

    /// Measure each isolated control before running the combined reuse contract.
    fn compare(&mut self, kind: FixtureKind, version: RouterOsVersion) -> io::Result<Comparison> {
        let mut expected = Evidence::default();
        let mut isolated_seconds = 0.0;
        for &mode in kind.reuse_modes() {
            let run = self.run(kind, version, mode)?;
            expected.extend(&run.evidence);
            isolated_seconds += run.seconds;
        }
        let reused = self.run(kind, version, "reuse-safe")?;
        expected
            .compare(&reused.evidence)
            .map_err(|error| io::Error::other(format!("{}/{}: {error}", reused.kind, reused.version)))?;
        Ok(Comparison {
            kind: reused.kind,
            version: reused.version,
            isolated_seconds,
            reused_seconds: reused.seconds,
            speedup: isolated_seconds / reused.seconds,
            same_command_contracts: true,
            same_asserted_commands: true,
            preserved_modeled_fields: true,
            command_version_router_entries: reused.evidence.command_keys.len(),
        })
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    fs::create_dir_all(&args.output_dir)?;
    let mut benchmark = Benchmark {
        output_dir: args.output_dir.clone(),
        shell: Shell::new()?,
        results: Vec::new(),
    };
    let mut comparisons = Vec::new();
    for kind in [FixtureKind::Peer, FixtureKind::Owned] {
        for &version in args.versions() {
            comparisons.push(benchmark.compare(kind, version)?);
            save(&benchmark.output_dir.join("comparisons.json"), &comparisons)?;
        }
    }
    println!("All control comparisons passed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn default_and_explicit_benchmarks_need_no_configuration_file() {
        let defaults = Args::from_args(&["benchmark"], &[]).unwrap();
        assert_eq!(defaults.versions(), DEFAULT_VERSIONS);
        assert_eq!(defaults.output_dir, Path::new(DEFAULT_OUTPUT_DIR));
        let focused = Args::from_args(
            &["benchmark"],
            &[
                "--version",
                "7.24.5",
                "--version",
                "6.49.22",
                "--output-dir",
                "local results",
            ],
        )
        .unwrap();
        assert_eq!(
            focused.versions(),
            [RouterOsVersion::V7_24_5, RouterOsVersion::V6_49_22]
        );
        assert_eq!(focused.output_dir, Path::new("local results"));
    }

    fn report() -> SchemaAuditReport {
        serde_json::from_value(json!({
            "observations": [{
                "router_os_version": "7.24.5", "command": "/ip/address/print", "model": "ip.address",
                "observed_fields": ["address", "dynamic"], "ignored_fields": [], "modeled_fields": ["address", "network"]
            }],
            "decode_failures": [], "target_failures": [],
            "inventories": [{
                "router_os_version": "7.24.5", "router": "owned", "discovery": "Unsupported", "discovery_failures": [],
                "commands": [{
                    "command": "/ip/address/print", "origin": "Fixture", "assertions": 1, "arguments": [],
                    "readable_properties": [], "modeled_fields": [], "observed_fields": [],
                    "unmodeled_properties": [], "unobserved_model_fields": [], "exercise": {"Read": {"rows": 1}}
                }]
            }]
        })).unwrap()
    }

    #[test]
    fn evidence_uses_persisted_model_ids_and_only_observed_modeled_fields() {
        let (evidence, clean) = Evidence::collect(&report());
        assert!(clean);
        assert_eq!(
            evidence.command_keys,
            BTreeSet::from(["7.24.5|owned|/ip/address/print".into()])
        );
        assert_eq!(evidence.asserted_commands, evidence.command_keys);
        assert_eq!(
            evidence.modeled_fields,
            BTreeSet::from([("7.24.5".into(), "ip.address".into(), "address".into())])
        );
    }

    #[test]
    fn comparison_requires_exact_commands_and_assertions_but_allows_extra_fields() {
        let (expected, _) = Evidence::collect(&report());
        let mut reused = Evidence::default();
        reused.extend(&expected);
        reused
            .modeled_fields
            .insert(("7.24.5".into(), "ip.address".into(), "network".into()));
        expected.compare(&reused).unwrap();
        assert!(reused.compare(&expected).is_err());
        reused.asserted_commands.clear();
        assert!(expected.compare(&reused).is_err());
        reused.extend(&expected);
        reused.command_keys.insert("7.24.5|other|/ip/address/print".into());
        assert!(expected.compare(&reused).is_err());
    }

    #[test]
    fn absent_inventories_and_ignored_fields_fail_the_run() {
        assert!(!Evidence::collect(&SchemaAuditReport::default()).1);
        let mut data = report();
        data.observations[0].ignored_fields.insert("unknown".into());
        assert!(!Evidence::collect(&data).1);
    }
}
