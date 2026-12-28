// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared catalog scheduling for owned and peer scenarios.

use core::future::Future;
use std::collections::VecDeque;
use std::io;
use std::path::Path;

use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::ScenarioConfig;
use tokio::task::JoinSet;

use super::GuestBudget;
use super::select_versions;
use crate::Result as AuditResult;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::checkpoint::Checkpoints;
use crate::schema_audit::checkpoint::atomic_write;
use crate::schema_audit::replay::capture_scope;

/// Guest reservation and reporting policy for a fixture.
#[derive(Debug, Clone, Copy)]
pub enum FixtureKind {
    /// One owned guest and individual release reports.
    Owned,
    /// A linked pair with a single aggregate report.
    Peer,
}

impl FixtureKind {
    /// Isolated CLI modes executed, in order, by this fixture's reuse-safe batch.
    #[must_use]
    pub const fn reuse_modes(self) -> &'static [&'static str] {
        match self {
            Self::Peer => &["dhcp", "pppoe", "dns", "diagnostics"],
            Self::Owned => &["interface-queues", "ppp-monitors", "proxy"],
        }
    }
}

/// Scheduling and output settings shared by the catalog examples.
#[derive(Debug)]
pub struct CatalogRun<'a> {
    /// Scenario template with the default release.
    pub template: &'a ScenarioConfig,
    /// Per-release resumable evidence.
    pub checkpoints: &'a Checkpoints,
    /// Fixture label used to distinguish checkpoints.
    pub fixture: &'a str,
    /// Requested scenario geometry.
    pub kind: FixtureKind,
    /// Maximum number of concurrent scenarios.
    pub jobs: usize,
    /// Aggregate destination.
    pub output: &'a Path,
}

impl CatalogRun<'_> {
    /// Run each release once and publish completed evidence after each worker finishes.
    ///
    /// # Errors
    /// Returns an error for invalid inputs, worker termination, or evidence I/O failures.
    /// A guest failure is retained inside the returned report.
    pub async fn run<F, Fut>(
        &self,
        catalog: bool,
        selected: &[RouterOsVersion],
        execute: F,
    ) -> io::Result<SchemaAuditReport>
    where
        F: Fn(ScenarioConfig, RouterOsVersion) -> Fut,
        Fut: Future<Output = AuditResult<SchemaAuditReport>> + Send + 'static,
    {
        let first = self
            .template
            .devices
            .first()
            .ok_or_else(|| io::Error::other("manifest has no guest"))?;
        if self.jobs == 0 {
            return Err(io::Error::other("at least one worker is required"));
        }
        let (label, count, router) = match self.kind {
            FixtureKind::Owned => ("owned", 1, first.name.as_str()),
            FixtureKind::Peer => ("peer", 2, "peer-client"),
        };
        let mut pending = VecDeque::from(select_versions(catalog, selected, first.version));
        let mut workers = JoinSet::new();
        let budget = GuestBudget::default();
        let mut report = SchemaAuditReport::default();
        while !pending.is_empty() || !workers.is_empty() {
            while workers.len() < self.jobs {
                let Some(version) = pending.pop_front() else { break };
                if let Some(saved) = self.checkpoints.load(version.as_str(), self.fixture)? {
                    println!("RouterOS {}: resumed completed {}", version.as_str(), self.fixture);
                    self.write_release(version, &saved)?;
                    report.merge(saved);
                    continue;
                }
                let mut config = self.template.clone();
                for device in &mut config.devices {
                    device.version = version;
                }
                let permit = budget.acquire(count).await?;
                let scope = format!("{label}:{}", self.fixture);
                let work = execute(config, version);
                workers.spawn(async move {
                    let _permit = permit;
                    (version, capture_scope(scope, Box::pin(work)).await)
                });
            }
            let Some(result) = workers.join_next().await else { break };
            let (version, evidence) = result.map_err(io::Error::other)?;
            match evidence {
                Ok(evidence) => {
                    self.checkpoints.save(version.as_str(), self.fixture, &evidence)?;
                    self.write_release(version, &evidence)?;
                    report.merge(evidence);
                }
                Err(error) => report.target_failures.push(self.checkpoints.save_failure(
                    version.as_str(),
                    self.fixture,
                    router,
                    error.to_string(),
                )?),
            }
            atomic_write(self.output, &serde_json::to_vec(&report).map_err(io::Error::other)?)?;
            println!(
                "RouterOS {}: saved {label} evidence to {} ({} cumulative failures)",
                version.as_str(),
                self.output.display(),
                report.target_failures.len()
            );
        }
        atomic_write(self.output, &serde_json::to_vec(&report).map_err(io::Error::other)?)?;
        Ok(report)
    }

    /// Recreate per-release reports even when only the checkpoints survived an interruption.
    fn write_release(&self, version: RouterOsVersion, evidence: &SchemaAuditReport) -> io::Result<()> {
        if matches!(self.kind, FixtureKind::Owned) {
            atomic_write(
                &self.output.with_extension(format!("{}.json", version.as_str())),
                &serde_json::to_vec(evidence).map_err(io::Error::other)?,
            )?;
        }
        Ok(())
    }
}
