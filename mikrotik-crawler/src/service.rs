// SPDX-License-Identifier: MIT OR Apache-2.0

//! Long-running crawler service orchestration.

use core::fmt;
use core::net::SocketAddr;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::sync::Arc;
use std::time::Instant;

use mikrotik_common::error_with_label;
use mikrotik_types::target::DeviceTarget;
use tokio::sync::Notify;
use tokio::sync::RwLock;
use tokio::sync::broadcast;
use tokio::task::JoinError;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tokio::time::interval;

use crate::config::CrawlerServiceConfig;
use crate::connector::RouterOsApiConnector;
use crate::connector::SnapshotClientConnector;
use crate::discovery::discovery_loop;
use crate::resolver::DirectTargetResolver;
use crate::resolver::TargetResolver;
use crate::snapshot::collect_target_snapshot_with_timeouts;
use crate::state::CrawlerStateProjection;
use crate::state::CrawlerStateSnapshot;
use crate::state::SnapshotEvent;
use crate::state::publish_event;
use crate::state::record_snapshot_result;
use crate::state::snapshot_targets_by_retry_priority;

/// Control handle for the long-running crawler service.
#[derive(Debug, Clone)]
pub struct CrawlerHandle {
    /// Shared crawler state.
    state: Arc<RwLock<CrawlerStateSnapshot>>,
    /// Snapshot/event broadcaster.
    events: broadcast::Sender<SnapshotEvent>,
    /// Wake-up signal for target or credential changes.
    snapshot_requested: Arc<Notify>,
}

impl CrawlerHandle {
    /// Return a consistent clone of the current crawler state.
    pub async fn state(&self) -> CrawlerStateSnapshot {
        self.state.read().await.clone()
    }

    /// Return counts and failures without cloning full device snapshots.
    pub async fn projection(&self) -> CrawlerStateProjection {
        let state = self.state.read().await;
        CrawlerStateProjection {
            targets: state.targets.len(),
            snapshots: state.snapshots.len(),
            failures: state.failures.clone(),
            statuses: state.statuses.clone(),
        }
    }

    /// Subscribe to crawler state changes.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<SnapshotEvent> {
        self.events.subscribe()
    }

    /// Insert or replace a target and request an immediate collection pass.
    pub async fn upsert_target(&self, target: DeviceTarget) {
        self.state.write().await.register(target, &self.events);
        self.snapshot_requested.notify_one();
    }

    /// Clear a failed target's backoff or pause and request a snapshot pass.
    ///
    /// Returns false if the address is unknown or has no outstanding failure.
    pub async fn retry_target(&self, address: SocketAddr) -> bool {
        let mut state = self.state.write().await;
        if !state.failures.contains_key(&address) {
            return false;
        }
        state.reset(address, &self.events);
        self.snapshot_requested.notify_one();
        true
    }

    /// Forget a target and its snapshots. Future discovery may register it again.
    ///
    /// Returns false for an unknown address.
    pub async fn remove_target(&self, address: SocketAddr) -> bool {
        let mut state = self.state.write().await;
        if !state.remove(address) {
            return false;
        }
        publish_event(&self.events, SnapshotEvent::TargetRemoved { address });
        true
    }
}

/// Failure to start or supervise the background crawler.
#[derive(Debug)]
pub enum ServiceError {
    /// A required interval or timeout was zero.
    ZeroDuration(&'static str),
    /// A worker returned before shutdown.
    WorkerExited,
    /// A worker panicked or was cancelled.
    WorkerFailed(JoinError),
    /// No workers remain to supervise.
    NoWorkers,
}

impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroDuration(field) => write!(f, "{field} must be positive"),
            Self::WorkerExited => f.write_str("crawler worker exited unexpectedly"),
            Self::WorkerFailed(error) => write!(f, "crawler worker failed: {error}"),
            Self::NoWorkers => f.write_str("crawler has no active workers"),
        }
    }
}

impl core::error::Error for ServiceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::WorkerFailed(error) => Some(error),
            _ => None,
        }
    }
}

/// Long-running crawler service with separate discovery and snapshot loops.
#[derive(Debug)]
pub struct CrawlerService {
    /// Control handle exposed to consumers.
    handle: CrawlerHandle,
    /// Observable background tasks.
    tasks: JoinSet<()>,
}

impl CrawlerService {
    /// Start the long-running crawler using the default binary API factory and resolver.
    ///
    /// # Errors
    ///
    /// Returns an error if any interval or timeout is zero.
    pub fn start(config: CrawlerServiceConfig) -> Result<Self, ServiceError> {
        let factory: Arc<dyn SnapshotClientConnector> = Arc::new(RouterOsApiConnector::new(config.protocol));
        let target_resolver: Arc<dyn TargetResolver> = Arc::new(DirectTargetResolver);
        Self::start_with_parts(config, factory, target_resolver)
    }

    /// Start the long-running crawler with explicit transport and target resolver dependencies.
    ///
    /// # Errors
    ///
    /// Returns an error if any interval or timeout is zero.
    pub fn start_with_parts(
        config: CrawlerServiceConfig,
        factory: Arc<dyn SnapshotClientConnector>,
        target_resolver: Arc<dyn TargetResolver>,
    ) -> Result<Self, ServiceError> {
        for (name, duration) in [
            ("discovery_interval", config.discovery_interval),
            ("snapshot_interval", config.snapshot_interval),
            ("connect_timeout", config.connect_timeout),
            ("command_timeout", config.command_timeout),
        ] {
            if duration.is_zero() {
                return Err(ServiceError::ZeroDuration(name));
            }
        }
        let (events, _) = broadcast::channel(256);
        let state = Arc::new(RwLock::new(CrawlerStateSnapshot::default()));
        let snapshot_requested = Arc::new(Notify::new());
        let handle = CrawlerHandle {
            state: Arc::clone(&state),
            events: events.clone(),
            snapshot_requested: Arc::clone(&snapshot_requested),
        };

        let CrawlerServiceConfig {
            address_family,
            discovery_interval,
            ..
        } = config;
        let mut tasks = JoinSet::new();
        tasks.spawn(snapshot_loop(
            Arc::clone(&state),
            events.clone(),
            factory,
            Arc::clone(&snapshot_requested),
            config,
        ));
        tasks.spawn(discovery_loop(
            Arc::clone(&state),
            events,
            target_resolver,
            snapshot_requested,
            address_family,
            discovery_interval,
        ));

        Ok(Self { handle, tasks })
    }

    /// Return a handle for reading crawler state and subscribing to updates.
    #[must_use]
    pub fn handle(&self) -> CrawlerHandle {
        self.handle.clone()
    }

    /// Wait until one of the crawler loops exits.
    ///
    /// A long-running crawler has no normal completion condition, so a completed
    /// loop is reported as an error for its supervisor to recover.
    ///
    /// # Errors
    ///
    /// Returns an error when a crawler loop exits or panics.
    pub async fn completed(&mut self) -> Result<(), ServiceError> {
        match self.tasks.join_next().await {
            Some(Ok(())) => Err(ServiceError::WorkerExited),
            Some(Err(error)) => Err(ServiceError::WorkerFailed(error)),
            None => Err(ServiceError::NoWorkers),
        }
    }

    /// Stop every crawler loop and wait for task cancellation to complete.
    pub async fn shutdown(&mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

impl Drop for CrawlerService {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

/// Refresh snapshots for all registered targets on a fixed interval.
async fn snapshot_loop(
    state: Arc<RwLock<CrawlerStateSnapshot>>,
    events: broadcast::Sender<SnapshotEvent>,
    factory: Arc<dyn SnapshotClientConnector>,
    snapshot_requested: Arc<Notify>,
    config: CrawlerServiceConfig,
) {
    register_seed_targets(&state, &events, config.seeds).await;
    let mut timer = interval(config.snapshot_interval);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);

    // The first interval tick is immediate. Consume it before the initial pass.
    timer.tick().await;
    loop {
        Box::pin(snapshot_once(
            &state,
            &events,
            Arc::clone(&factory),
            config.snapshot_concurrency,
            config.connect_timeout,
            config.command_timeout,
        ))
        .await;
        tokio::select! {
            _ = timer.tick() => {}
            () = snapshot_requested.notified() => {}
        }
    }
}

/// Register initial seed targets.
async fn register_seed_targets(
    state: &Arc<RwLock<CrawlerStateSnapshot>>,
    events: &broadcast::Sender<SnapshotEvent>,
    seeds: Vec<DeviceTarget>,
) {
    let mut state = state.write().await;
    for seed in seeds {
        let address = seed.address;
        if !state.targets.contains_key(&address) {
            state.register(seed, events);
        }
    }
}

/// Run one snapshot refresh pass for the current target registry.
async fn snapshot_once(
    state: &Arc<RwLock<CrawlerStateSnapshot>>,
    events: &broadcast::Sender<SnapshotEvent>,
    factory: Arc<dyn SnapshotClientConnector>,
    snapshot_concurrency: NonZeroUsize,
    connect_timeout: Duration,
    command_timeout: Duration,
) {
    let targets = {
        let state = state.read().await;
        snapshot_targets_by_retry_priority(&state, Instant::now(), connect_timeout, command_timeout)
    };
    let mut in_flight = JoinSet::new();
    let mut targets = targets.into_iter();
    let snapshot_concurrency = snapshot_concurrency.get();

    loop {
        while in_flight.len() < snapshot_concurrency {
            let Some(target) = targets.next() else {
                break;
            };
            // A previous job may have occupied the last slot while a target was replaced.
            if !state.read().await.is_current(&target) {
                continue;
            }
            let task_factory = Arc::clone(&factory);
            in_flight.spawn(async move {
                let result = collect_target_snapshot_with_timeouts(
                    task_factory,
                    &target.target,
                    target.connect_timeout,
                    target.command_timeout,
                )
                .await;
                (target, result)
            });
        }

        let Some(joined) = in_flight.join_next().await else {
            break;
        };
        match joined {
            Ok((target, result)) => Box::pin(record_snapshot_result(state, events, &target, result)).await,
            Err(error) => error_with_label!("crawler", "snapshot task failed: {error}"),
        }
    }
}

#[cfg(test)]
mod tests;
