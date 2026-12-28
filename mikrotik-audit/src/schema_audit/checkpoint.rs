// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic audit checkpoints. Completion is exact-version and source-fingerprint local.

use core::hash::Hasher as _;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::io;
use std::io::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use serde::Deserialize;
use serde::Serialize;

use super::SchemaAuditReport;
use super::SchemaTargetFailure;
use super::inventory::CommandExercise;

/// Changes to checkpoint semantics invalidate older evidence.
const FORMAT: u32 = 1;
/// Unique filenames avoid overwriting evidence from interrupted attempts.
static ATTEMPT: AtomicU64 = AtomicU64::new(0);

/// Content-scoped storage shared by the menu, owned, and peer runners.
#[derive(Debug, Clone)]
pub struct Checkpoints {
    /// Parent of content-scoped immutable evidence attempts.
    directory: PathBuf,
    /// Source, executable, and selected-input cache identity.
    fingerprint: String,
    /// Whether this run intentionally bypasses existing completion.
    fresh: bool,
}

#[derive(Serialize, Deserialize)]
/// One immutable attempt, including failed or interrupted-contract evidence.
struct Checkpoint {
    /// Checkpoint semantics version.
    format: u32,
    /// Source and executable cache identity.
    fingerprint: String,
    /// Exact guest release.
    version: String,
    /// Exact executable contract identity.
    fixture: String,
    /// Evidence retained from this attempt.
    report: SchemaAuditReport,
}

impl Checkpoints {
    /// Fingerprint workspace sources, fixture inputs, and the running executable.
    ///
    /// Source edits conservatively invalidate all fixtures. Executable content
    /// prevents an older binary from crediting evidence to newer source files.
    ///
    /// # Errors
    /// Returns filesystem or invalid checkpoint-directory errors.
    pub fn new(directory: PathBuf, workspace: &Path, inputs: &[u8], fresh: bool) -> io::Result<Self> {
        let mut files = Vec::new();
        for entry in fs::read_dir(workspace)? {
            let path = entry?.path();
            if path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("mikrotik-"))
            {
                source_files(&path, &mut files)?;
            } else if path
                .extension()
                .is_some_and(|extension| extension == "toml" || extension == "lock")
            {
                // Cargo.lock is swapped by RBMT; generated lockfiles are stable inputs.
                if path.file_name().is_some_and(|name| name != "Cargo.lock") {
                    files.push(path);
                }
            }
        }
        files.sort();
        let mut hash = ContentHash::default();
        hash.add(&FORMAT.to_le_bytes());
        hash.add(inputs);
        for path in files {
            hash.add(
                path.strip_prefix(workspace)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .as_bytes(),
            );
            hash.add(&fs::read(path)?);
        }
        hash.add(&fs::read(std::env::current_exe()?)?);
        fs::create_dir_all(&directory)?;
        Ok(Self {
            directory,
            fingerprint: hash.finish(),
            fresh,
        })
    }

    /// Build standalone runner storage from an explicit scenario manifest and contract.
    ///
    /// # Errors
    /// Returns manifest, workspace, or fingerprint filesystem errors.
    pub fn for_manifest(
        output: &Path,
        manifest: &Path,
        fixture: &str,
        directory: Option<PathBuf>,
        fresh: bool,
    ) -> io::Result<Self> {
        let mut inputs = fs::read(manifest)?;
        inputs.extend_from_slice(fixture.as_bytes());
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .ok_or_else(|| io::Error::other("workspace root missing"))?;
        Self::new(
            directory.unwrap_or_else(|| output.with_extension("checkpoints")),
            workspace,
            &inputs,
            fresh,
        )
    }

    /// Persist a startup or fixture error without fabricating an empty successful inventory.
    ///
    /// # Errors
    /// Returns checkpoint serialization or filesystem errors.
    pub fn save_failure(
        &self,
        version: &str,
        fixture: &str,
        router: &str,
        message: String,
    ) -> io::Result<SchemaTargetFailure> {
        let failure = SchemaTargetFailure {
            router_os_version: version.into(),
            router: router.into(),
            message,
        };
        self.save(
            version,
            fixture,
            &SchemaAuditReport {
                target_failures: vec![failure.clone()],
                ..SchemaAuditReport::default()
            },
        )?;
        Ok(failure)
    }

    /// Include the prior report that determines which operations this run selects.
    ///
    /// # Errors
    /// Returns prior-report read errors. Changing selection evidence invalidates completion.
    pub fn with_prior_report(mut self, prior: Option<&Path>) -> io::Result<Self> {
        if let Some(path) = prior {
            let mut hash = ContentHash::default();
            hash.add(self.fingerprint.as_bytes());
            hash.add(&fs::read(path)?);
            self.fingerprint = hash.finish();
        }
        Ok(self)
    }

    /// Load only clean completed evidence for this version and fixture.
    ///
    /// Malformed, stale, incomplete, and other-version attempts remain on disk
    /// but cannot suppress fresh work. Historical failures are never erased.
    ///
    /// # Errors
    /// Returns directory enumeration or checkpoint read errors.
    pub fn load(&self, version: &str, fixture: &str) -> io::Result<Option<SchemaAuditReport>> {
        if self.fresh {
            return Ok(None);
        }
        let directory = self.key_directory(version, fixture);
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut paths = entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        paths.sort();
        for path in paths.into_iter().rev() {
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            if path.file_stem().is_none_or(|name| {
                !name
                    .to_string_lossy()
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
            }) {
                continue;
            }
            let bytes = fs::read(path)?;
            let Ok(saved) = serde_json::from_slice::<Checkpoint>(&bytes) else {
                return Ok(None);
            };
            if saved.format == FORMAT
                && saved.fingerprint == self.fingerprint
                && saved.version == version
                && saved.fixture == fixture
            {
                return Ok(complete(&saved.report, version).then_some(saved.report));
            }
        }
        Ok(None)
    }

    /// Save an immutable attempt using an atomic rename, including failures.
    ///
    /// # Errors
    /// Returns serialization or filesystem errors.
    pub fn save(&self, version: &str, fixture: &str, report: &SchemaAuditReport) -> io::Result<()> {
        let directory = self.key_directory(version, fixture);
        fs::create_dir_all(&directory)?;
        let saved = Checkpoint {
            format: FORMAT,
            fingerprint: self.fingerprint.clone(),
            version: version.into(),
            fixture: fixture.into(),
            report: report.clone(),
        };
        let path = directory.join(format!(
            "{:039}-{}-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_nanos(),
            std::process::id(),
            ATTEMPT.fetch_add(1, Ordering::Relaxed)
        ));
        atomic_write(&path, &serde_json::to_vec(&saved).map_err(io::Error::other)?)
    }

    /// Separate releases and contracts without accepting path components from callers.
    fn key_directory(&self, version: &str, fixture: &str) -> PathBuf {
        let mut hash = ContentHash::default();
        hash.add(version.as_bytes());
        hash.add(fixture.as_bytes());
        self.directory.join(&self.fingerprint).join(hash.finish())
    }
}

/// Report cleanliness alone does not prove command contracts completed.
#[must_use]
pub fn complete(report: &SchemaAuditReport, version: &str) -> bool {
    report.is_clean()
        && !report.inventories.is_empty()
        && report
            .observations
            .iter()
            .all(|observation| observation.router_os_version == version)
        && report.inventories.iter().all(|inventory| {
            inventory.router_os_version == version
                && inventory.discovery_failures.is_empty()
                && !inventory.commands.is_empty()
                && inventory.commands.iter().all(|entry| {
                    entry.argument_failures.is_empty()
                        && entry.property_failures.is_empty()
                        && match entry.exercise {
                            CommandExercise::Read { .. } | CommandExercise::Sampled { .. } => entry.assertions > 0,
                            CommandExercise::ProbedMutation { assertions }
                            | CommandExercise::CheckedNoOp { assertions }
                            | CommandExercise::CheckedRejection { assertions } => {
                                assertions > 0 && entry.assertions > 0
                            }
                            CommandExercise::Unavailable(_) | CommandExercise::ConsoleOnly => true,
                            _ => false,
                        }
                })
        })
}

/// Replace a derived report atomically; immutable attempts use unique paths.
///
/// # Errors
/// Returns filesystem errors; an interrupted temporary file is never loaded.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        ATTEMPT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(temporary, path)
}

/// Gather deterministic source and fixture inputs while excluding runtime artifacts.
fn source_files(directory: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            // Native cache reports grow during an audit; they are runtime evidence, not fixture inputs.
            if path
                .file_name()
                .is_some_and(|name| name != "data" && name != "target" && name != ".git" && name != ".chr-cache")
            {
                source_files(&path, files)?;
            }
        } else if path
            .extension()
            .is_some_and(|extension| matches!(extension.to_str(), Some("rs" | "toml" | "json")))
        {
            files.push(path);
        }
    }
    Ok(())
}

/// Two domain-separated standard hash lanes for a non-security cache identity.
/// Buffered hashing avoids spending guest-startup time walking executable bytes in debug builds.
struct ContentHash(DefaultHasher, DefaultHasher);
impl Default for ContentHash {
    fn default() -> Self {
        let mut second = DefaultHasher::new();
        second.write(b"chr-checkpoint-second-lane");
        Self(DefaultHasher::new(), second)
    }
}
impl ContentHash {
    /// Include lengths and contents so input boundaries remain distinct.
    fn add(&mut self, bytes: &[u8]) {
        self.0.write_usize(bytes.len());
        self.1.write_usize(bytes.len());
        self.0.write(bytes);
        self.1.write(bytes);
    }
    /// Render the two non-security hash lanes.
    fn finish(self) -> String {
        format!("{:016x}{:016x}", self.0.finish(), self.1.finish())
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_qemu_runner::RouterOsVersion;
    use mikrotik_qemu_runner::ScenarioConfig;

    use super::*;
    use crate::schema_audit::execution::CatalogRun;
    use crate::schema_audit::execution::FixtureKind;
    use crate::schema_audit::inventory::CommandInventory;
    use crate::schema_audit::inventory::CommandOrigin;
    use crate::schema_audit::inventory::DiscoveryStatus;
    use crate::schema_audit::inventory::empty_coverage;

    fn report() -> SchemaAuditReport {
        let mut command = empty_coverage("/owned/set".into(), CommandOrigin::Fixture);
        command.exercise = CommandExercise::ProbedMutation { assertions: 2 };
        command.assertions = 2;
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
    }

    #[test]
    fn accepted_calls_and_other_releases_never_suppress_work() {
        let mut report = report();
        assert!(complete(&report, "7.24.5"));
        assert!(!complete(&report, "6.49.22"));
        report.inventories[0].commands[0].assertions = 0;
        assert!(!complete(&report, "7.24.5"));
    }

    #[test]
    fn interrupted_corrupt_and_failed_attempts_are_retained_without_credit() {
        let root = std::env::temp_dir().join(format!(
            "chr-checkpoint-{}-{}",
            std::process::id(),
            ATTEMPT.fetch_add(1, Ordering::Relaxed)
        ));
        let checkpoints = Checkpoints {
            directory: root.clone(),
            fingerprint: "source-a".into(),
            fresh: false,
        };
        checkpoints.save("7.24.5", "owned", &report()).unwrap();
        let directory = checkpoints.key_directory("7.24.5", "owned");
        fs::write(directory.join("interrupted.tmp"), b"partial").unwrap();
        fs::write(directory.join("0000-1-1.json"), b"partial").unwrap();
        let mut failed = report();
        failed.inventories[0].commands[0].assertions = 0;
        checkpoints.save("7.24.5", "owned", &failed).unwrap();
        assert!(checkpoints.load("7.24.5", "owned").unwrap().is_none());
        checkpoints.save("7.24.5", "owned", &report()).unwrap();
        assert!(checkpoints.load("7.24.5", "owned").unwrap().is_some());
        assert!(checkpoints.load("6.49.22", "owned").unwrap().is_none());
        assert!(checkpoints.load("7.24.5", "other").unwrap().is_none());
        let stale = Checkpoints {
            fingerprint: "source-b".into(),
            ..checkpoints.clone()
        };
        assert!(stale.load("7.24.5", "owned").unwrap().is_none());
        let fresh = Checkpoints {
            fresh: true,
            ..checkpoints
        };
        assert!(fresh.load("7.24.5", "owned").unwrap().is_none());
        assert_eq!(fs::read_dir(directory).unwrap().count(), 5);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn changing_source_or_manifest_inputs_invalidates_completed_evidence() {
        let root = std::env::temp_dir().join(format!(
            "chr-source-checkpoint-{}-{}",
            std::process::id(),
            ATTEMPT.fetch_add(1, Ordering::Relaxed)
        ));
        let source = root.join("mikrotik-fixture/src");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("lib.rs"), b"original-source").unwrap();
        let runtime = root.join("mikrotik-fixture/.chr-cache/audit-evidence");
        fs::create_dir_all(&runtime).unwrap();
        fs::write(runtime.join("aggregate.json"), b"original-runtime-evidence").unwrap();
        let first = Checkpoints::new(root.join("checkpoints"), &root, b"manifest-a", false).unwrap();
        first.save("7.24.5", "owned", &report()).unwrap();
        assert!(first.load("7.24.5", "owned").unwrap().is_some());
        fs::write(runtime.join("aggregate.json"), b"new-runtime-evidence").unwrap();
        let changed_runtime = Checkpoints::new(root.join("checkpoints"), &root, b"manifest-a", false).unwrap();
        assert!(changed_runtime.load("7.24.5", "owned").unwrap().is_some());
        let changed_input = Checkpoints::new(root.join("checkpoints"), &root, b"manifest-b", false).unwrap();
        assert!(changed_input.load("7.24.5", "owned").unwrap().is_none());
        fs::write(source.join("lib.rs"), b"changed-source").unwrap();
        let changed_source = Checkpoints::new(root.join("checkpoints"), &root, b"manifest-a", false).unwrap();
        assert!(changed_source.load("7.24.5", "owned").unwrap().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn catalog_runs_each_version_once_and_resumes_without_starting_guests() {
        let root = std::env::temp_dir().join(format!(
            "chr-catalog-{}-{}",
            std::process::id(),
            ATTEMPT.fetch_add(1, Ordering::Relaxed)
        ));
        let checkpoints = Checkpoints {
            directory: root.clone(),
            fingerprint: "catalog".into(),
            fresh: false,
        };
        let template = ScenarioConfig::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
        )
        .unwrap();
        let output = root.join("aggregate.json");
        let run = CatalogRun {
            template: &template,
            checkpoints: &checkpoints,
            fixture: "owned",
            kind: FixtureKind::Owned,
            jobs: 2,
            output: &output,
        };
        let versions = [RouterOsVersion::V7_24_5; 2];
        let first = run
            .run(false, &versions, |config, version| async move {
                assert!(config.devices.iter().all(|device| device.version == version));
                Ok(report())
            })
            .await
            .unwrap();
        assert_eq!(first.inventories.len(), 1);
        let release = output.with_extension("7.24.5.json");
        let expected = fs::read(&release).unwrap();
        fs::remove_file(&release).unwrap();
        fs::remove_file(&output).unwrap();
        let resumed = run
            .run(false, &versions, |_, _| async {
                panic!("completed release executed twice")
            })
            .await
            .unwrap();
        assert_eq!(resumed.inventories.len(), 1);
        assert_eq!(fs::read(release).unwrap(), expected);
        assert!(output.exists());
        fs::remove_dir_all(root).unwrap();
    }
}
