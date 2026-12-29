// SPDX-License-Identifier: MIT OR Apache-2.0

use mikrotik_client::Error as ClientError;
use mikrotik_types::device::RouterOsSnapshot;
use mikrotik_types::target::Credentials;
use time::OffsetDateTime;

use super::*;
use crate::CollectedSnapshot;
use crate::FailureKind;
use crate::TargetStatus;
use crate::connector::BoxFuture;
use crate::connector::DiscoveryClient;
use crate::error::Error;
use crate::error::Result;

struct FakeClient;

impl DiscoveryClient for FakeClient {
    fn snapshot<'a>(&'a self, target_address: &'a str) -> BoxFuture<'a, Result<CollectedSnapshot>> {
        Box::pin(async move {
            Ok(CollectedSnapshot {
                target_address: target_address.parse().unwrap(),
                collected_at: OffsetDateTime::UNIX_EPOCH,
                snapshot_duration: Duration::ZERO,
                snapshot: RouterOsSnapshot::default(),
            })
        })
    }
}

struct FakeConnector {
    fail: bool,
}

impl SnapshotClientConnector for FakeConnector {
    fn connect<'a>(&'a self, _target: &'a DeviceTarget) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        Box::pin(async move {
            if self.fail {
                Err(Error::InvalidTarget {
                    address: "invalid".to_owned(),
                    message: "failed".to_owned(),
                })
            } else {
                Ok(Arc::new(FakeClient) as Arc<dyn DiscoveryClient>)
            }
        })
    }
}

fn target(address: &str, username: &str) -> DeviceTarget {
    DeviceTarget {
        address: address.parse().unwrap(),
        credentials: Credentials {
            username: username.to_owned(),
            password: None,
        },
    }
}

fn handle() -> CrawlerHandle {
    let (events, _) = broadcast::channel(8);
    CrawlerHandle {
        state: Arc::new(RwLock::new(CrawlerStateSnapshot::default())),
        events,
        snapshot_requested: Arc::new(Notify::new()),
    }
}

#[tokio::test]
async fn handle_upserts_targets_projects_state_and_publishes_events() {
    let handle = handle();
    let mut events = handle.subscribe();
    let first = target("192.0.2.1:8728", "first");
    handle.upsert_target(first.clone()).await;
    assert!(matches!(
        events.recv().await.unwrap(),
        SnapshotEvent::TargetDiscovered { address } if address == first.address
    ));

    let replacement = target("192.0.2.1:8728", "replacement");
    handle.upsert_target(replacement.clone()).await;
    assert_eq!(
        handle
            .state()
            .await
            .targets
            .get(&replacement.address)
            .unwrap()
            .credentials
            .username,
        "replacement"
    );
    let projection = handle.projection().await;
    assert_eq!(projection.targets, 1);
    assert_eq!(projection.snapshots, 0);
    assert!(projection.failures.is_empty());
}

#[tokio::test]
async fn seed_registration_deduplicates_addresses_without_replacing_credentials() {
    let state = Arc::new(RwLock::new(CrawlerStateSnapshot::default()));
    let (events, mut receiver) = broadcast::channel(8);
    register_seed_targets(
        &state,
        &events,
        vec![target("192.0.2.1:8728", "first"), target("192.0.2.1:8728", "second")],
    )
    .await;
    assert_eq!(state.read().await.targets.len(), 1);
    assert_eq!(
        state.read().await.targets.values().next().unwrap().credentials.username,
        "first"
    );
    assert!(matches!(
        receiver.recv().await.unwrap(),
        SnapshotEvent::TargetDiscovered { .. }
    ));
    assert!(receiver.try_recv().is_err());
}

#[tokio::test]
async fn permanent_failure_is_reported_until_the_target_is_replaced() {
    let handle = handle();
    let original = target("192.0.2.1:8729", "old");
    handle.upsert_target(original.clone()).await;
    let mut events = handle.subscribe();
    let job = snapshot_targets_by_retry_priority(
        &handle.state().await,
        Instant::now(),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )
    .remove(0);
    let denied = || {
        Err(Error::Client(ClientError::PermissionDenied {
            command: "/system/resource/print".into(),
            message: "denied".into(),
        }))
    };
    Box::pin(record_snapshot_result(&handle.state, &handle.events, &job, denied())).await;
    let SnapshotEvent::SnapshotFailed { address, error } = events.recv().await.unwrap() else {
        panic!("expected a failed snapshot");
    };
    assert_eq!(error.kind, FailureKind::PermissionDenied);
    assert_eq!(error.command.as_deref(), Some("/system/resource/print"));
    assert_eq!(handle.projection().await.failures[&address], error);
    let jobs = |state: &CrawlerStateSnapshot| {
        snapshot_targets_by_retry_priority(
            state,
            Instant::now() + Duration::from_secs(86_400),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
    };
    assert!(jobs(&handle.state().await).is_empty());

    assert_eq!(handle.projection().await.statuses[&address], TargetStatus::Paused);
    assert!(handle.retry_target(address).await);
    assert_eq!(jobs(&handle.state().await).len(), 1);
    let replacement = target("192.0.2.1:8729", "new");
    handle.upsert_target(replacement.clone()).await;
    // An earlier job can still finish after credentials were updated.
    Box::pin(record_snapshot_result(&handle.state, &handle.events, &job, denied())).await;
    let state = handle.state().await;
    assert!(state.failures.is_empty());
    assert_eq!(jobs(&state)[0].target, replacement);
}

#[tokio::test]
async fn snapshot_pass_records_successes_and_failures_with_one_worker() {
    let state = Arc::new(RwLock::new(CrawlerStateSnapshot::default()));
    let target = target("192.0.2.1:8728", "admin");
    state.write().await.register(target.clone(), &broadcast::channel(1).0);
    let (events, mut receiver) = broadcast::channel(8);
    let connector: Arc<dyn SnapshotClientConnector> = Arc::new(FakeConnector { fail: false });

    Box::pin(snapshot_once(
        &state,
        &events,
        connector,
        NonZeroUsize::MIN,
        Duration::from_secs(1),
        Duration::from_secs(1),
    ))
    .await;
    let SnapshotEvent::SnapshotUpdated {
        topology_node_key,
        snapshot,
    } = receiver.recv().await.unwrap()
    else {
        panic!("expected a snapshot update")
    };
    let view = state.read().await.clone();
    assert_eq!(view.snapshots.len(), 1);
    assert!(Arc::ptr_eq(&view.snapshots[&topology_node_key], &snapshot));

    assert!(matches!(
        receiver.try_recv().unwrap(),
        SnapshotEvent::StatusChanged {
            previous: TargetStatus::Pending,
            status: TargetStatus::Healthy,
            ..
        }
    ));
    let connector: Arc<dyn SnapshotClientConnector> = Arc::new(FakeConnector { fail: true });
    Box::pin(snapshot_once(
        &state,
        &events,
        connector,
        NonZeroUsize::MIN,
        Duration::from_secs(1),
        Duration::from_secs(1),
    ))
    .await;
    assert!(state.read().await.failures.contains_key(&target.address));
    assert!(matches!(
        receiver.recv().await.unwrap(),
        SnapshotEvent::SnapshotFailed { .. }
    ));
}

#[derive(Default)]
struct HeldConnector {
    started: Notify,
    release: Notify,
}

impl SnapshotClientConnector for HeldConnector {
    fn connect<'a>(&'a self, _: &'a DeviceTarget) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        Box::pin(async move {
            self.started.notify_one();
            self.release.notified().await;
            Ok(Arc::new(FakeClient) as Arc<dyn DiscoveryClient>)
        })
    }
}

#[tokio::test]
async fn replacing_a_target_during_collection_discards_the_in_flight_snapshot() {
    let handle = handle();
    let device = target("192.0.2.1:8729", "admin");
    let address = device.address;
    handle.upsert_target(device.clone()).await;
    let connector = Arc::new(HeldConnector::default());
    let mut events = handle.subscribe();
    let pass = Box::pin(snapshot_once(
        &handle.state,
        &handle.events,
        connector.clone(),
        NonZeroUsize::MIN,
        Duration::from_secs(1),
        Duration::from_secs(1),
    ));
    let replace = async {
        connector.started.notified().await;
        assert!(handle.remove_target(address).await);
        handle.upsert_target(device).await;
        connector.release.notify_one();
    };
    tokio::join!(pass, replace);
    assert!(matches!(
        events.try_recv().unwrap(),
        SnapshotEvent::TargetRemoved { .. }
    ));
    assert!(matches!(
        events.try_recv().unwrap(),
        SnapshotEvent::TargetDiscovered { .. }
    ));
    assert!(events.try_recv().is_err());
    let projection = handle.projection().await;
    assert_eq!(projection.snapshots, 0);
    assert_eq!(projection.statuses[&address], TargetStatus::Pending);
}

#[tokio::test]
async fn manual_retry_clears_backoff_and_rejects_stale_results() {
    let handle = handle();
    let device = target("192.0.2.7:8729", "admin");
    let address = device.address;
    assert!(!handle.retry_target(address).await);
    handle.upsert_target(device.clone()).await;
    handle.snapshot_requested.notified().await;
    let mut events = handle.subscribe();
    let jobs = |state: &CrawlerStateSnapshot| {
        snapshot_targets_by_retry_priority(
            state,
            Instant::now() + Duration::from_secs(120),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
    };
    let timeout = || {
        Err(Error::CommandTimeout {
            command: "/system/resource/print".into(),
            duration: Duration::from_secs(1),
        })
    };
    let original = jobs(&handle.state().await).remove(0);
    Box::pin(record_snapshot_result(
        &handle.state,
        &handle.events,
        &original,
        timeout(),
    ))
    .await;
    let TargetStatus::Retrying(schedule) = handle.projection().await.statuses[&address] else {
        panic!("expected backoff")
    };
    assert_eq!(schedule.consecutive_failures, 1);
    assert!(schedule.remaining() <= Duration::from_secs(60));
    assert!(handle.retry_target(address).await);
    handle.snapshot_requested.notified().await;
    assert!(!handle.retry_target(address).await);
    assert!(matches!(
        events.try_recv().unwrap(),
        SnapshotEvent::SnapshotFailed { .. }
    ));
    assert!(matches!(
        events.try_recv().unwrap(),
        SnapshotEvent::StatusChanged {
            status: TargetStatus::Retrying(_),
            ..
        }
    ));
    assert!(matches!(
        events.try_recv().unwrap(),
        SnapshotEvent::StatusChanged {
            status: TargetStatus::Pending,
            ..
        }
    ));
    Box::pin(record_snapshot_result(
        &handle.state,
        &handle.events,
        &original,
        timeout(),
    ))
    .await;
    assert!(events.try_recv().is_err());
    let current = jobs(&handle.state().await).remove(0);
    assert_eq!(current.target, device);
    let result = FakeClient.snapshot(&address.to_string()).await;
    Box::pin(record_snapshot_result(&handle.state, &handle.events, &current, result)).await;
    let projection = handle.projection().await;
    assert!(projection.failures.is_empty());
    assert_eq!(projection.statuses[&address], TargetStatus::Healthy);
    assert!(!handle.retry_target(address).await);
    assert!(handle.remove_target(address).await);
    assert!(!handle.remove_target(address).await);
    let projection = handle.projection().await;
    assert_eq!(projection.snapshots, 0);
    assert!(projection.statuses.is_empty());
    handle.upsert_target(device).await;
    Box::pin(record_snapshot_result(
        &handle.state,
        &handle.events,
        &current,
        timeout(),
    ))
    .await;
    assert_eq!(handle.projection().await.statuses[&address], TargetStatus::Pending);
}

#[test]
fn invalid_intervals_are_rejected_before_spawning_workers() {
    let mut config = CrawlerServiceConfig::new(Vec::new());
    config.discovery_interval = Duration::ZERO;
    assert!(matches!(
        CrawlerService::start(config),
        Err(ServiceError::ZeroDuration("discovery_interval"))
    ));
    let mut config = CrawlerServiceConfig::new(Vec::new());
    config.snapshot_interval = Duration::ZERO;
    assert!(matches!(
        CrawlerService::start(config),
        Err(ServiceError::ZeroDuration("snapshot_interval"))
    ));
}

#[tokio::test]
async fn completed_reports_empty_normal_and_panicking_worker_sets() {
    let mut empty = CrawlerService {
        handle: handle(),
        tasks: JoinSet::new(),
    };
    assert_eq!(
        empty.completed().await.unwrap_err().to_string(),
        "crawler has no active workers"
    );

    let mut completed = CrawlerService {
        handle: handle(),
        tasks: JoinSet::new(),
    };
    completed.tasks.spawn(async {});
    assert_eq!(
        completed.completed().await.unwrap_err().to_string(),
        "crawler worker exited unexpectedly"
    );

    let mut panicked = CrawlerService {
        handle: handle(),
        tasks: JoinSet::new(),
    };
    panicked.tasks.spawn(async { panic!("worker panic") });
    assert!(
        panicked
            .completed()
            .await
            .unwrap_err()
            .to_string()
            .starts_with("crawler worker failed:")
    );
}

#[tokio::test]
async fn service_start_exposes_a_handle_and_shutdown_aborts_workers() {
    let config = CrawlerServiceConfig::new(vec![target("192.0.2.1:8728", "admin")]);
    let connector: Arc<dyn SnapshotClientConnector> = Arc::new(FakeConnector { fail: false });
    let resolver: Arc<dyn TargetResolver> = Arc::new(DirectTargetResolver);
    let mut service = CrawlerService::start_with_parts(config, connector, resolver).unwrap();
    let service_handle = service.handle();

    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if !service_handle.state().await.targets.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    service.shutdown().await;
    assert!(service.tasks.is_empty());
}
