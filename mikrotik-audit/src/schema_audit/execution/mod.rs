// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared guest budgeting and useful audit-throughput measurements.
mod catalog;
use core::future::Future;
use core::time::Duration;
use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

pub use catalog::CatalogRun;
pub use catalog::FixtureKind;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use mikrotik_qemu_runner::RouterOsVersion;
use serde::Deserialize;
use serde::Serialize;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::Semaphore;

use super::SchemaAuditReport;
use super::checkpoint::complete;
use super::inventory::CommandExercise;
use crate::Result as AuditResult;

/// Maximum live local guests owned by one coverage scheduler.
pub const GUEST_LIMIT: usize = 4;

/// One shared budget; a pair acquires both slots atomically.
#[derive(Debug, Clone)]
pub struct GuestBudget(Arc<Semaphore>);

impl Default for GuestBudget {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(GUEST_LIMIT)))
    }
}
impl GuestBudget {
    /// Reserve a single guest or an entire pair without partially holding a pair.
    ///
    /// # Errors
    /// Returns invalid guest-count or closed scheduler errors.
    pub async fn acquire(&self, guests: u32) -> io::Result<OwnedSemaphorePermit> {
        if guests == 0 || guests > GUEST_LIMIT as u32 {
            return Err(io::Error::other("guest cost must be 1..=4"));
        }
        self.0
            .clone()
            .acquire_many_owned(guests)
            .await
            .map_err(io::Error::other)
    }
}

/// Wall-clock measurements distinguish resumed evidence from new execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionMetrics {
    /// Exact catalog version.
    pub version: String,
    /// Selected executable contract.
    pub fixture: String,
    /// Total duration including guest startup and cleanup.
    pub total_ms: f64,
    /// Guest startup duration when the runner exposes phase measurements.
    pub boot_ms: Option<f64>,
    /// Baseline and connection setup duration.
    pub setup_ms: Option<f64>,
    /// Fixture command and assertion duration.
    pub probe_ms: Option<f64>,
    /// Verified restoration duration.
    pub cleanup_ms: Option<f64>,
    /// Checkpoint load/write duration.
    pub checkpoint_ms: f64,
    /// Required guest slots.
    pub guests: u32,
    /// Checkpoints or prior selection evidence satisfied the work without starting QEMU.
    pub resumed: bool,
    /// Independently checked execution command entries, deduplicated across routers.
    pub verified_entries: usize,
    /// Model/field pairs decoded from actual rows, deduplicated within this fixture.
    pub exercised_fields: usize,
    /// Entries newly proved relative to exact-version prior evidence.
    pub newly_verified_entries: usize,
    /// New model/field pairs relative to exact-version prior evidence.
    pub newly_exercised_fields: usize,
    /// This fixture has no remaining failure or unchecked contract.
    pub complete: bool,
}

impl ExecutionMetrics {
    /// Measure evidence against a prior report without inferring proof from acceptance.
    #[must_use]
    pub fn new(
        version: &str,
        fixture: &str,
        guests: u32,
        duration: Duration,
        report: &SchemaAuditReport,
        prior: Option<&SchemaAuditReport>,
        resumed: bool,
    ) -> Self {
        let entries = verified(report, version);
        let fields = fields(report, version);
        let prior_entries = prior.map(|report| verified(report, version)).unwrap_or_default();
        let prior_fields = prior.map(|report| self::fields(report, version)).unwrap_or_default();
        Self {
            version: version.into(),
            fixture: fixture.into(),
            guests,
            total_ms: duration.as_secs_f64() * 1000.0,
            boot_ms: None,
            setup_ms: None,
            probe_ms: None,
            cleanup_ms: None,
            checkpoint_ms: 0.0,
            resumed,
            verified_entries: entries.len(),
            exercised_fields: fields.len(),
            newly_verified_entries: if resumed {
                0
            } else {
                entries.difference(&prior_entries).count()
            },
            newly_exercised_fields: if resumed {
                0
            } else {
                fields.difference(&prior_fields).count()
            },
            complete: complete(report, version),
        }
    }
}

/// Run work while holding the entire guest allocation through cleanup and drop.
///
/// # Errors
/// Returns budget errors or the work's error.
pub async fn budgeted<T, F>(budget: &GuestBudget, guests: u32, work: F) -> AuditResult<T>
where
    F: Future<Output = AuditResult<T>>,
{
    let _permit = budget.acquire(guests).await?;
    work.await
}

/// Select assertion-backed commands from the exact requested release.
fn verified(report: &SchemaAuditReport, version: &str) -> BTreeSet<String> {
    report
        .inventories
        .iter()
        .filter(|inventory| inventory.router_os_version == version)
        .flat_map(|inventory| &inventory.commands)
        .filter(|entry| {
            entry.property_failures.is_empty()
                && entry.argument_failures.is_empty()
                && match entry.exercise {
                    CommandExercise::Read { .. } | CommandExercise::Sampled { .. } => entry.assertions > 0,
                    CommandExercise::ProbedMutation { assertions }
                    | CommandExercise::CheckedNoOp { assertions }
                    | CommandExercise::CheckedRejection { assertions } => assertions > 0 && entry.assertions > 0,
                    _ => false,
                }
        })
        .map(|entry| entry.command.clone())
        .collect()
}
/// Intersect observed and declared fields after successful strict decoding.
fn fields(report: &SchemaAuditReport, version: &str) -> BTreeSet<(String, String)> {
    report
        .observations
        .iter()
        .filter(|observation| observation.router_os_version == version && observation.ignored_fields.is_empty())
        .flat_map(|observation| {
            observation
                .observed_fields
                .intersection(&observation.modeled_fields)
                .map(|field| (observation.model.clone(), field.clone()))
        })
        .collect()
}

/// Live evidence and phase timings returned by reusable guest batches.
#[derive(Debug)]
pub struct MeasuredAudit {
    /// Loaded evidence excluded from fresh execution gains.
    pub resumed_evidence: SchemaAuditReport,
    /// Command and field evidence, including failures.
    pub report: SchemaAuditReport,
    /// Time to create the owned scenario and finish bootstrap.
    pub boot_ms: f64,
    /// Time to connect and capture the reusable configuration baseline.
    pub setup_ms: f64,
    /// Time spent executing fixture contracts.
    pub probe_ms: f64,
    /// Time spent restoring and verifying the baseline.
    pub cleanup_ms: f64,
}

/// Select and deduplicate exact guest releases without substituting evidence across releases.
#[must_use]
pub fn select_versions(catalog: bool, selected: &[RouterOsVersion], default: RouterOsVersion) -> Vec<RouterOsVersion> {
    let versions = if catalog {
        ROUTEROS_VERSIONS.to_vec()
    } else if selected.is_empty() {
        vec![default]
    } else {
        selected.to_vec()
    };
    let mut seen = BTreeSet::new();
    versions.into_iter().filter(|version| seen.insert(*version)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn pairs_reserve_slots_atomically_and_cancellation_releases_them() {
        let budget = GuestBudget::default();
        let first = budget.acquire(2).await.unwrap();
        let second = budget.acquire(2).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), budget.acquire(1))
                .await
                .is_err()
        );
        drop(first);
        let third = budget.acquire(2).await.unwrap();
        assert_eq!(budget.0.available_permits(), 0);
        drop(second);
        drop(third);
        assert_eq!(budget.0.available_permits(), GUEST_LIMIT);
        assert!(budget.acquire(5).await.is_err());
    }
}
