// SPDX-License-Identifier: MIT OR Apache-2.0

use core::future::pending;
use core::num::NonZeroUsize;

use tokio::sync::broadcast;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::time::timeout;

use super::*;
use crate::FailureKind;
use crate::TargetFailure;
use crate::TargetStatus;

#[test]
fn snapshot_targets_prioritize_transient_failures_and_skip_permanent_ones() {
    let mut state = CrawlerStateSnapshot::default();
    for address in ["10.0.0.2", "10.0.0.1", "10.0.0.3"] {
        state.register(target(address), &broadcast::channel(1).0);
    }
    state
        .failures
        .insert(socket("10.0.0.2"), TargetFailure::new(FailureKind::Timeout, "timeout"));
    state.failures.insert(
        socket("10.0.0.3"),
        TargetFailure::new(FailureKind::InvalidCredentials, "authentication failed"),
    );

    state.statuses.insert(socket("10.0.0.3"), TargetStatus::Paused);
    let targets =
        snapshot_targets_by_retry_priority(&state, Instant::now(), DEFAULT_CONNECT_TIMEOUT, DEFAULT_COMMAND_TIMEOUT)
            .into_iter()
            .map(|target| target.target.address.to_string())
            .collect::<Vec<_>>();

    assert_eq!(targets, ["10.0.0.2:8728", "10.0.0.1:8728"]);
}

#[tokio::test]
#[allow(clippy::large_stack_arrays)]
async fn crawl_follows_mikrotik_neighbors_and_falls_back_for_unconnected_topology() {
    let factory = Arc::new(FakeFactory::new([
        snapshot(
            "10.0.0.1",
            "r1",
            "s1",
            [neighbor("ether1", "10.0.0.2", "r2"), non_mikrotik_neighbor("10.0.0.99")],
        ),
        snapshot("10.0.0.2", "r2", "s2", [neighbor("ether1", "10.0.0.1", "r1")]),
    ]));
    let seed = target("10.0.0.1");

    let report = Crawler::new(factory).crawl(seed).await.unwrap();

    assert_eq!(report.failed_targets, Vec::new());
    assert_eq!(report.graph.nodes.len(), 2);
    assert_eq!(report.graph.edges.len(), 1);
    assert!(report.graph.edges[0].is_fallback());
    assert!(
        report
            .graph
            .nodes
            .iter()
            .all(|node| node.status == NetworkNodeStatus::Collected)
    );
}

#[tokio::test]
#[allow(clippy::large_stack_arrays)]
async fn crawl_keeps_neighbor_evidence_for_already_seen_targets() {
    let factory = Arc::new(FakeFactory::new([
        snapshot(
            "10.100.0.155",
            "Rt_Border",
            "border-serial",
            [
                neighbor_with_remote_interface("sfp4-Orbitel", "10.100.0.220", "Rt_Sonata", "ether1"),
                neighbor_with_remote_interface("sfp4-Orbitel", "10.100.0.230", "Sonata-Orbitel", "bridge"),
            ],
        ),
        snapshot(
            "10.100.0.220",
            "Rt_Sonata",
            "sonata-serial",
            [neighbor_with_remote_interface(
                "ether1",
                "10.100.0.230",
                "Sonata-Orbitel",
                "bridge",
            )],
        ),
        snapshot("10.100.0.230", "Sonata-Orbitel", "radio-serial", []),
    ]));

    let report = Crawler::new(factory)
        .with_config(CrawlConfig {
            max_depth: 2,
            max_devices: 1_000,
            max_concurrency: NonZeroUsize::new(16).unwrap(),
            address_family: AddressFamily::Ipv4,
            connect_retries: DEFAULT_CONNECT_RETRIES,
        })
        .crawl(target("10.100.0.155"))
        .await
        .unwrap();

    let sonata = report.graph.node_key_for_target_address("10.100.0.220").unwrap();
    let radio = report.graph.node_key_for_target_address("10.100.0.230").unwrap();
    assert!(report.graph.edges.iter().any(|edge| {
        edge.is_wireless()
            && ((&edge.local_node == sonata && &edge.remote_node == radio)
                || (&edge.local_node == radio && &edge.remote_node == sonata))
    }));
}

#[tokio::test]
#[allow(clippy::large_stack_arrays)]
async fn crawl_many_collects_multiple_seed_targets() {
    let factory = Arc::new(FakeFactory::new([
        snapshot("10.0.0.1", "r1", "s1", []),
        snapshot("10.0.0.2", "r2", "s2", []),
    ]));

    let report = Crawler::new(factory)
        .crawl_many([target("10.0.0.1"), target("10.0.0.2")])
        .await
        .unwrap();

    assert_eq!(report.failed_targets, Vec::new());
    assert_eq!(collected_count(&report.graph), 2);
}

#[tokio::test]
#[allow(clippy::large_stack_arrays)]
async fn crawl_honors_max_depth() {
    let factory = Arc::new(FakeFactory::new([
        snapshot("10.0.0.1", "r1", "s1", [neighbor("ether1", "10.0.0.2", "r2")]),
        snapshot("10.0.0.2", "r2", "s2", []),
    ]));
    let seed = target("10.0.0.1");

    let report = Crawler::new(factory)
        .with_config(CrawlConfig {
            max_depth: 0,
            max_devices: 1_000,
            max_concurrency: NonZeroUsize::new(16).unwrap(),
            address_family: AddressFamily::Ipv4,
            ..CrawlConfig::default()
        })
        .crawl(seed)
        .await
        .unwrap();

    assert_eq!(report.graph.nodes.len(), 1);
    assert_eq!(collected_count(&report.graph), 1);
    assert_eq!(inferred_count(&report.graph), 0);
}

#[tokio::test]
#[allow(clippy::large_stack_arrays)]
async fn crawl_honors_max_devices() {
    let factory = Arc::new(FakeFactory::new([
        snapshot("10.0.0.1", "r1", "s1", [neighbor("ether1", "10.0.0.2", "r2")]),
        snapshot("10.0.0.2", "r2", "s2", []),
    ]));
    let seed = target("10.0.0.1");

    let report = Crawler::new(factory)
        .with_config(CrawlConfig {
            max_depth: 10,
            max_devices: 1,
            max_concurrency: NonZeroUsize::new(16).unwrap(),
            address_family: AddressFamily::Ipv4,
            ..CrawlConfig::default()
        })
        .crawl(seed)
        .await
        .unwrap();

    assert_eq!(collected_count(&report.graph), 1);
}

#[tokio::test]
async fn crawl_records_failed_targets_and_continues() {
    let factory = Arc::new(FakeFactory::new(vec![snapshot(
        "10.0.0.1",
        "r1",
        "s1",
        [neighbor("ether1", "10.0.0.2", "r2")],
    )]));
    let seed = target("10.0.0.1");

    let report = Crawler::new(factory).crawl(seed).await.unwrap();

    assert_eq!(report.failed_targets.len(), 1);
    assert_eq!(report.failed_targets[0].address, "10.0.0.2:8728");
    assert_eq!(collected_count(&report.graph), 1);
    assert_eq!(inferred_count(&report.graph), 1);
    assert_eq!(report.graph.edges.len(), 1);
    assert!(report.graph.edges[0].is_fallback());
}

#[tokio::test]
#[allow(clippy::large_stack_arrays)]
async fn crawl_retries_timed_out_targets() {
    let factory = Arc::new(TimeoutOnceFactory::new([
        snapshot("10.0.0.1", "r1", "s1", [neighbor("ether1", "10.0.0.2", "r2")]),
        snapshot("10.0.0.2", "r2", "s2", []),
    ]));
    let seed = target("10.0.0.1");

    let report = Crawler::new(factory.clone())
        .with_config(CrawlConfig {
            max_depth: 1,
            max_devices: 1_000,
            max_concurrency: NonZeroUsize::new(1).unwrap(),
            connect_retries: 1,
            address_family: AddressFamily::Ipv4,
        })
        .crawl(seed)
        .await
        .unwrap();

    assert_eq!(report.failed_targets, Vec::new());
    assert_eq!(collected_count(&report.graph), 2);
    assert_eq!(
        factory.connects(),
        vec![
            "10.0.0.1:8728".to_owned(),
            "10.0.0.2:8728".to_owned(),
            "10.0.0.2:8728".to_owned()
        ]
    );
}

#[tokio::test]
async fn crawl_records_failed_seed_targets() {
    let factory = Arc::new(FakeFactory::new([]));
    let report = Crawler::new(factory).crawl(target("10.0.0.1")).await.unwrap();

    assert_eq!(report.failed_targets.len(), 1);
    assert_eq!(report.failed_targets[0].address, "10.0.0.1:8728");
    assert_eq!(collected_count(&report.graph), 0);
}

#[tokio::test]
#[allow(clippy::large_stack_arrays)]
async fn crawl_avoids_cycles() {
    let factory = Arc::new(FakeFactory::new([
        snapshot("10.0.0.1", "r1", "s1", [neighbor("ether1", "10.0.0.2", "r2")]),
        snapshot("10.0.0.2", "r2", "s2", [neighbor("ether1", "10.0.0.1", "r1")]),
    ]));
    let seed = target("10.0.0.1");

    let report = Crawler::new(factory.clone()).crawl(seed).await.unwrap();

    assert_eq!(report.failed_targets, Vec::new());
    assert_eq!(
        factory.connects(),
        vec!["10.0.0.1:8728".to_owned(), "10.0.0.2:8728".to_owned()]
    );
}

#[tokio::test]
#[allow(clippy::large_stack_arrays)]
async fn crawl_uses_static_target_resolver_for_discovered_neighbors() {
    let factory = Arc::new(FakeFactory::new([
        snapshot("127.0.0.1:5001", "r1", "s1", [neighbor("ether1", "10.0.0.2", "r2")]),
        snapshot("127.0.0.1:5002", "r2", "s2", []),
    ]));
    let resolver =
        StaticTargetResolver::new().with_target("10.0.0.2".parse().unwrap(), "127.0.0.1:5002".parse().unwrap());

    let report = Crawler::new(factory.clone())
        .with_target_resolver(Arc::new(resolver))
        .crawl(target("127.0.0.1:5001"))
        .await
        .unwrap();

    assert_eq!(report.failed_targets, Vec::new());
    assert_eq!(
        factory.connects(),
        vec!["127.0.0.1:5001".to_owned(), "127.0.0.1:5002".to_owned()]
    );
    assert_eq!(collected_count(&report.graph), 2);
}

#[tokio::test]
async fn duplicate_seeds_and_unresolvable_neighbors_do_not_consume_the_device_budget() {
    let mut missing = neighbor("ether1", "10.0.0.3", "missing");
    missing.address = None;
    let seed = snapshot(
        "10.0.0.1",
        "seed",
        "s1",
        [
            missing,
            neighbor("ether2", "2001:db8::1", "filtered"),
            neighbor("ether3", "10.0.0.4", "unmapped"),
            neighbor("ether4", "10.0.0.2", "reachable"),
        ],
    );
    let factory = Arc::new(FakeFactory::new(vec![
        seed,
        snapshot("10.0.0.2", "reachable", "s2", []),
    ]));
    let resolver = StaticTargetResolver::new()
        .with_target("2001:db8::1".parse().unwrap(), socket("10.0.0.5"))
        .with_target("10.0.0.2".parse().unwrap(), socket("10.0.0.2"));
    let report = Crawler::new(factory.clone())
        .with_config(CrawlConfig {
            max_devices: 2,
            address_family: AddressFamily::Ipv4,
            ..CrawlConfig::default()
        })
        .with_target_resolver(Arc::new(resolver))
        .crawl_many([target("10.0.0.1"), target("10.0.0.1")])
        .await
        .unwrap();
    assert!(report.failed_targets.is_empty());
    assert_eq!(collected_count(&report.graph), 2);
    assert_eq!(factory.connects(), ["10.0.0.1:8728", "10.0.0.2:8728"]);
}

/// Dropping a connection future closes its channel, even when it never resolved.
#[derive(Debug)]
struct PendingConnector(mpsc::Sender<oneshot::Receiver<()>>);

impl SnapshotClientConnector for PendingConnector {
    fn connect<'a>(&'a self, _target: &'a DeviceTarget) -> BoxFuture<'a, Result<Arc<dyn DiscoveryClient>>> {
        Box::pin(async move {
            let (_guard, closed) = oneshot::channel();
            self.0.send(closed).await.unwrap();
            pending().await
        })
    }
}

#[tokio::test]
async fn cancelling_a_crawl_drops_every_in_flight_connection() {
    timeout(Duration::from_secs(3), async {
        let (tx, mut rx) = mpsc::channel(2);
        let crawler = Crawler::new(Arc::new(PendingConnector(tx))).with_config(CrawlConfig {
            max_concurrency: NonZeroUsize::new(2).unwrap(),
            ..CrawlConfig::default()
        });
        let task = tokio::spawn(async move { crawler.crawl_many([target("10.0.0.1"), target("10.0.0.2")]).await });
        let first = rx.recv().await.unwrap();
        let second = rx.recv().await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(first.await.is_err());
        assert!(second.await.is_err());
    })
    .await
    .unwrap();
}
