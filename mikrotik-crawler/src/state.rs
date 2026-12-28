// SPDX-License-Identifier: MIT OR Apache-2.0

//! In-memory state for the long-running crawler service.

use core::net::IpAddr;
use core::net::SocketAddr;
use core::time::Duration;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use mikrotik_types::device::TopologyNodeKey;
use mikrotik_types::target::DeviceTarget;
use tokio::sync::RwLock;
use tokio::sync::broadcast;

use crate::CollectedSnapshot;
use crate::TargetFailure;
use crate::error::FailureKind;
use crate::error::Result;

/// Cap the delay before a transient failure becomes eligible for another snapshot pass.
const MAX_RETRY_INTERVAL: Duration = Duration::from_secs(15 * 60);
/// Retry interval for API-refused and unreachable targets.
const SLOW_FAILURE_RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Retry interval for timeout and transient targets.
const FAST_FAILURE_RETRY_INTERVAL: Duration = Duration::from_secs(60);
/// Maximum timeout used for targets that repeatedly time out.
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// In-memory state kept by the long-running crawler.
#[derive(Debug, Clone, Default)]
pub struct CrawlerStateSnapshot {
    /// Current target registry keyed by connectable target address.
    pub targets: BTreeMap<SocketAddr, DeviceTarget>,
    /// Latest successful snapshot per stable topology identity.
    pub snapshots: BTreeMap<TopologyNodeKey, Arc<CollectedSnapshot>>,
    /// Latest classified failure per target address.
    pub failures: BTreeMap<SocketAddr, TargetFailure>,
    /// Current collection status per registered target.
    pub statuses: BTreeMap<SocketAddr, TargetStatus>,
    /// Identify registrations independently of their credentials, including remove/reinsert cycles.
    revisions: BTreeMap<SocketAddr, u64>,
    /// Registration counter retained across removals.
    next_revision: u64,
}

/// Lightweight operational projection that excludes full device snapshots.
#[derive(Debug, Clone, Default)]
pub struct CrawlerStateProjection {
    /// Number of registered targets.
    pub targets: usize,
    /// Number of devices with a successful snapshot.
    pub snapshots: usize,
    /// Latest classified failure per target address.
    pub failures: BTreeMap<SocketAddr, TargetFailure>,
    /// Current collection status per registered target.
    pub statuses: BTreeMap<SocketAddr, TargetStatus>,
}

/// Collection state of a registered target, independent of any historical snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetStatus {
    /// Awaiting collection after registration or a manual retry.
    Pending,
    /// The last collection succeeded.
    Healthy,
    /// Automatic retry is scheduled after a transient failure.
    Retrying(RetrySchedule),
    /// Automatic collection stopped until explicitly resumed.
    Paused,
}

/// Backoff for consecutive transient failures of the same kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetrySchedule {
    /// Cause of the current backoff.
    pub kind: FailureKind,
    /// Number of consecutive failures with this cause.
    pub consecutive_failures: u32,
    /// Earliest instant the snapshot loop may retry.
    pub next_retry_at: Instant,
}

impl RetrySchedule {
    /// Time until eligibility, or zero if a retry is already due.
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.next_retry_at.saturating_duration_since(Instant::now())
    }
}

impl CrawlerStateSnapshot {
    /// Start a new registration so results from queued or running jobs cannot replace it.
    pub(crate) fn register(&mut self, target: DeviceTarget, events: &broadcast::Sender<SnapshotEvent>) {
        let address = target.address;
        self.targets.insert(address, target);
        publish_event(events, SnapshotEvent::TargetDiscovered { address });
        self.reset(address, events);
    }

    /// Invalidate older jobs and make the target eligible for the next pass.
    pub(crate) fn reset(&mut self, address: SocketAddr, events: &broadcast::Sender<SnapshotEvent>) {
        self.next_revision = self.next_revision.wrapping_add(1);
        self.revisions.insert(address, self.next_revision);
        self.failures.remove(&address);
        self.transition(address, TargetStatus::Pending, events);
    }

    /// Forget a registration and its collection history, returning whether it existed.
    pub(crate) fn remove(&mut self, address: SocketAddr) -> bool {
        if self.targets.remove(&address).is_none() {
            return false;
        }
        self.revisions.remove(&address);
        self.failures.remove(&address);
        self.statuses.remove(&address);
        self.snapshots.retain(|_, snapshot| snapshot.target_address != address);
        true
    }

    /// Store a status and notify subscribers only when an existing status changes.
    fn transition(&mut self, address: SocketAddr, status: TargetStatus, events: &broadcast::Sender<SnapshotEvent>) {
        if let Some(previous) = self.statuses.insert(address, status)
            && previous != status
        {
            publish_event(
                events,
                SnapshotEvent::StatusChanged {
                    address,
                    previous,
                    status,
                },
            );
        }
    }

    /// Check whether a queued job still belongs to the current registration.
    pub(crate) fn is_current(&self, job: &SnapshotTargetJob) -> bool {
        self.revisions.get(&job.target.address) == Some(&job.revision)
    }

    /// Return the current backoff only for targets awaiting an automatic retry.
    fn retry(&self, address: SocketAddr) -> Option<&RetrySchedule> {
        match self.statuses.get(&address) {
            Some(TargetStatus::Retrying(schedule)) => Some(schedule),
            _ => None,
        }
    }
}

/// Snapshot job selected for the current pass.
#[derive(Debug, Clone)]
pub(crate) struct SnapshotTargetJob {
    /// Registration at the time this job was selected.
    pub(crate) revision: u64,
    /// Target to snapshot.
    pub(crate) target: DeviceTarget,
    /// Connect timeout for this attempt.
    pub(crate) connect_timeout: Duration,
    /// Command timeout for this attempt.
    pub(crate) command_timeout: Duration,
}

/// Event emitted when crawler state changes.
#[derive(Debug, Clone)]
pub enum SnapshotEvent {
    /// A target was added to the registry.
    TargetDiscovered {
        /// Connectable target address.
        address: SocketAddr,
    },
    /// A target was removed from the registry.
    TargetRemoved {
        /// Previously registered address.
        address: SocketAddr,
    },
    /// An existing target changed state or received a new retry schedule.
    StatusChanged {
        /// Connectable target address.
        address: SocketAddr,
        /// Status before the transition.
        previous: TargetStatus,
        /// Status after the transition.
        status: TargetStatus,
    },
    /// A device snapshot was refreshed.
    SnapshotUpdated {
        /// Stable topology identity.
        topology_node_key: TopologyNodeKey,
        /// Refreshed snapshot shared with the crawler state.
        snapshot: Arc<CollectedSnapshot>,
    },
    /// A target collection failed.
    SnapshotFailed {
        /// Connectable target address.
        address: SocketAddr,
        /// Classified collection failure.
        error: TargetFailure,
    },
}

/// Publish a best-effort state event.
///
/// A broadcast send only fails when there are no active subscribers. State is
/// already committed before publication, so this condition is diagnostic and
/// must not fail collection.
pub(crate) fn publish_event(events: &broadcast::Sender<SnapshotEvent>, event: SnapshotEvent) {
    if events.send(event).is_err() {
        tracing::trace!("crawler state event had no active subscribers");
    }
}

/// Return retry-eligible snapshot targets with currently failed targets first.
pub(crate) fn snapshot_targets_by_retry_priority(
    state: &CrawlerStateSnapshot,
    now: Instant,
    default_connect_timeout: Duration,
    default_command_timeout: Duration,
) -> Vec<SnapshotTargetJob> {
    let mut targets = state
        .targets
        .values()
        .filter_map(|target| {
            if state.statuses.get(&target.address) == Some(&TargetStatus::Paused) {
                return None;
            }
            let retry = state.retry(target.address);
            if retry.is_some_and(|retry| retry.next_retry_at > now) {
                return None;
            }
            Some(SnapshotTargetJob {
                target: target.clone(),
                revision: state.revisions[&target.address],
                connect_timeout: next_timeout(retry, default_connect_timeout),
                command_timeout: next_timeout(retry, default_command_timeout),
            })
        })
        .collect::<Vec<_>>();
    targets.sort_by(|left, right| {
        let left_failed = state.failures.contains_key(&left.target.address);
        let right_failed = state.failures.contains_key(&right.target.address);
        right_failed
            .cmp(&left_failed)
            .then_with(|| left.target.address.cmp(&right.target.address))
    });
    targets
}

/// Store one snapshot result in shared state.
pub(crate) async fn record_snapshot_result(
    state: &Arc<RwLock<CrawlerStateSnapshot>>,
    events: &broadcast::Sender<SnapshotEvent>,
    job: &SnapshotTargetJob,
    result: Result<CollectedSnapshot>,
) {
    // A crawl started before a credential update must not block the replacement target.
    let mut state = state.write().await;
    let address = job.target.address;
    if !state.is_current(job) {
        return;
    }
    match result {
        Ok(snapshot) => {
            let topology_node_key = snapshot.topology_node_key();
            let target_aliases = snapshot_target_aliases(&snapshot);
            let snapshot = Arc::new(snapshot);
            state.failures.remove(&address);
            // A working alias clears transient backoff but cannot prove another login succeeded.
            let aliases: Vec<_> = state
                .failures
                .iter()
                .filter_map(|(other, failure)| {
                    (failure.kind.is_retryable() && target_aliases.contains(&other.ip())).then_some(*other)
                })
                .collect();
            for alias in aliases {
                state.failures.remove(&alias);
                state.transition(alias, TargetStatus::Pending, events);
            }
            state.snapshots.insert(topology_node_key.clone(), Arc::clone(&snapshot));
            publish_event(
                events,
                SnapshotEvent::SnapshotUpdated {
                    topology_node_key,
                    snapshot,
                },
            );
            state.transition(address, TargetStatus::Healthy, events);
        }
        Err(error) => {
            let error = TargetFailure::from(&error);
            let status = if error.kind.is_retryable() {
                TargetStatus::Retrying(next_retry_state(state.retry(address), error.kind))
            } else {
                TargetStatus::Paused
            };
            state.failures.insert(address, error.clone());
            publish_event(events, SnapshotEvent::SnapshotFailed { address, error });
            state.transition(address, status, events);
        }
    }
}

/// Return all address strings that should collapse onto one successful device.
fn snapshot_target_aliases(snapshot: &CollectedSnapshot) -> BTreeSet<IpAddr> {
    let mut aliases = BTreeSet::new();
    aliases.insert(snapshot.target_address.ip());
    aliases.extend(snapshot.management_addresses());
    aliases
}

/// Build retry state for a fresh failed attempt.
fn next_retry_state(previous: Option<&RetrySchedule>, kind: FailureKind) -> RetrySchedule {
    let consecutive_failures = previous.map_or(1, |previous| {
        if previous.kind == kind {
            previous.consecutive_failures.saturating_add(1)
        } else {
            1
        }
    });
    RetrySchedule {
        kind,
        consecutive_failures,
        next_retry_at: Instant::now() + retry_interval(kind, consecutive_failures),
    }
}

/// Double the delay for consecutive failures of the same kind, up to fifteen minutes.
fn retry_interval(kind: FailureKind, failures: u32) -> Duration {
    let base = match kind {
        FailureKind::ApiRefused | FailureKind::NetworkUnreachable => SLOW_FAILURE_RETRY_INTERVAL,
        _ => FAST_FAILURE_RETRY_INTERVAL,
    };
    base.saturating_mul(backoff_factor(failures.saturating_sub(1)))
        .min(MAX_RETRY_INTERVAL)
}

/// Saturate the multiplier even when the service has been running for many retries.
fn backoff_factor(exponent: u32) -> u32 {
    1_u32.checked_shl(exponent).unwrap_or(u32::MAX)
}

/// Increase each configured timeout independently, without shortening a longer user setting.
fn next_timeout(retry: Option<&RetrySchedule>, default: Duration) -> Duration {
    match retry {
        Some(retry) if retry.kind == FailureKind::Timeout => default
            .saturating_mul(backoff_factor(retry.consecutive_failures))
            .min(MAX_TIMEOUT.max(default)),
        _ => default,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use mikrotik_types::target::Credentials;
    use mikrotik_types::target::DeviceTarget;

    use super::*;
    use crate::config::DEFAULT_COMMAND_TIMEOUT;
    use crate::config::DEFAULT_CONNECT_TIMEOUT;

    #[test]
    fn retry_selector_skips_targets_before_next_retry() {
        let mut state = CrawlerStateSnapshot::default();
        let address = socket("10.0.0.1");
        state.targets.insert(address, target("10.0.0.1"));
        state
            .failures
            .insert(address, TargetFailure::new(FailureKind::Timeout, "timeout"));
        state.statuses.insert(
            address,
            TargetStatus::Retrying(RetrySchedule {
                kind: FailureKind::Timeout,
                consecutive_failures: 1,
                next_retry_at: Instant::now() + Duration::from_secs(60),
            }),
        );

        assert!(
            snapshot_targets_by_retry_priority(
                &state,
                Instant::now(),
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_COMMAND_TIMEOUT
            )
            .is_empty()
        );
    }

    #[test]
    fn timeout_retry_doubles_timeout_until_cap() {
        let first = next_retry_state(None, FailureKind::Timeout);
        let second = next_retry_state(Some(&first), FailureKind::Timeout);
        let third = next_retry_state(Some(&second), FailureKind::Timeout);

        assert_eq!(
            next_timeout(Some(&first), DEFAULT_CONNECT_TIMEOUT),
            Duration::from_secs(10)
        );
        assert_eq!(
            next_timeout(Some(&second), DEFAULT_CONNECT_TIMEOUT),
            Duration::from_secs(20)
        );
        assert_eq!(
            next_timeout(Some(&third), DEFAULT_CONNECT_TIMEOUT),
            Duration::from_secs(30)
        );
        assert_eq!(
            next_timeout(Some(&first), DEFAULT_COMMAND_TIMEOUT),
            Duration::from_secs(30)
        );
        assert_eq!(
            next_timeout(Some(&third), Duration::from_secs(45)),
            Duration::from_secs(45)
        );
    }

    #[test]
    fn retry_interval_doubles_caps_and_resets_on_a_different_failure() {
        assert_eq!(retry_interval(FailureKind::Timeout, 1), FAST_FAILURE_RETRY_INTERVAL);
        assert_eq!(retry_interval(FailureKind::Timeout, 2), FAST_FAILURE_RETRY_INTERVAL * 2);
        assert_eq!(retry_interval(FailureKind::ApiRefused, 1), SLOW_FAILURE_RETRY_INTERVAL);
        assert_eq!(retry_interval(FailureKind::ApiRefused, u32::MAX), MAX_RETRY_INTERVAL);
        let first = next_retry_state(None, FailureKind::Timeout);
        let retry = next_retry_state(Some(&first), FailureKind::ApiRefused);
        assert_eq!(retry.consecutive_failures, 1);
        assert_eq!(
            next_timeout(Some(&retry), DEFAULT_COMMAND_TIMEOUT),
            DEFAULT_COMMAND_TIMEOUT
        );
    }

    fn target(address: &str) -> DeviceTarget {
        DeviceTarget {
            address: socket(address),
            credentials: Credentials {
                username: "admin".to_owned(),
                password: Some("password".to_owned()),
            },
        }
    }

    fn socket(address: &str) -> SocketAddr {
        format!("{address}:8728").parse().unwrap()
    }
}
