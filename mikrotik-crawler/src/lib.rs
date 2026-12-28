// SPDX-License-Identifier: MIT OR Apache-2.0

//! Recursive read-only discovery crawler.
//!
//! This module owns the crawler orchestration: connecting to seed targets,
//! collecting [`mikrotik_types::device::RouterOsSnapshot`] values, resolving
//! discovered neighbor addresses, and returning a [`CrawlReport`] with the
//! resulting [`mikrotik_graphviz::graph::model::NetworkGraph`].
//!
//! The crawler only calls read-oriented `print` commands, apart from the
//! authentication handshake required by the `RouterOS` API. Recursive discovery
//! is driven by `/ip/neighbor/print`; logical BGP edges are collected from BGP
//! session and connection state after a device is reached. If a BGP peer is
//! intentionally not crawled, the graph builder can still represent it as an
//! opaque inferred peer from the local router's BGP configuration.
//!
//! A [`resolver::TargetResolver`] is used when the discovered address differs from the
//! connectable target. This is common in QEMU runner scenarios, where routers discover
//! each other by in-topology addresses but the host reaches each CHR through a
//! forwarded `host:port`.
//!
//! Target failures are recorded in [`CrawlReport::failed_targets`].
//! Authentication failures for neighbor-discovered targets also annotate the
//! inferred graph node so topology output can show the device in place with a
//! wrong-credentials marker.

pub mod error;
pub mod resolver;

mod collected;
mod config;
mod connector;
mod discovery;
mod oneshot;
mod service;
mod snapshot;
mod state;
mod telemetry;

pub use collected::CollectedSnapshot;
pub use config::AddressFamily;
pub use config::CrawlConfig;
pub use config::CrawlerServiceConfig;
pub use config::DEFAULT_COMMAND_TIMEOUT;
pub use config::DEFAULT_CONNECT_RETRIES;
pub use config::DEFAULT_CONNECT_TIMEOUT;
pub use config::DEFAULT_WORKER_STACK_SIZE;
pub use connector::BoxFuture;
pub use connector::DiscoveryClient;
pub use connector::RouterOsApiConnector;
pub use connector::SnapshotClientConnector;
pub use connector::builder_from_target;
pub use error::FailureKind;
pub use error::TargetFailure;
pub use oneshot::CrawlFailure;
pub use oneshot::CrawlReport;
pub use oneshot::Crawler;
pub use service::CrawlerHandle;
pub use service::CrawlerService;
pub use service::ServiceError;
pub use snapshot::collect_snapshot_from;
pub use snapshot::collector::SnapshotSource;
pub use state::CrawlerStateProjection;
pub use state::CrawlerStateSnapshot;
pub use state::RetrySchedule;
pub use state::SnapshotEvent;
pub use state::TargetStatus;
pub use telemetry::TelemetrySnapshot;
pub use telemetry::collect_target_telemetry;

#[cfg(test)]
mod tests;
