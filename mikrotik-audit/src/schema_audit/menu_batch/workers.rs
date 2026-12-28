// SPDX-License-Identifier: MIT OR Apache-2.0

//! Menu worker scheduling and failure accounting.

use core::time::Duration;
use std::collections::BTreeSet;
use std::collections::VecDeque;

use mikrotik_client::Client;
use mikrotik_client::ClientBuilder;
use mikrotik_qemu_runner::ScenarioConfig;
use tokio::task::JoinSet;

use super::super::SchemaAuditReport;
use super::super::SchemaTargetFailure;
use super::super::inventory::CommandCoverage;
use super::super::inventory::CommandExercise;
use super::super::inventory::CommandFailureKind;
use super::FamilyMetadata;
use super::MenuFamily;
use super::engine;
use super::resource_locks;
use super::retained_failures;
use super::retries::FailedWorker;
use super::verified_paths;
use crate::Error;

/// Retain connection failures and explain why pending work was left unresolved.
pub(super) fn record_failed_connection(
    report: &mut SchemaAuditReport,
    config: &ScenarioConfig,
    error: &Error,
    consecutive: usize,
    pending: usize,
) -> bool {
    let version = config.devices[0].version.as_str();
    tracing::warn!(router_os_version = version, error = %error,
        consecutive_connection_failures = consecutive, "ready guest session could not reconnect");
    report.target_failures.push(SchemaTargetFailure {
        router_os_version: version.into(),
        router: config.devices[0].name.clone(),
        message: error.to_string(),
    });
    if !exhausted_connections(consecutive) {
        return false;
    }
    report.target_failures.push(SchemaTargetFailure {
        router_os_version: version.into(),
        router: config.devices[0].name.clone(),
        message: format!("owned guest remained unresponsive; {pending} pending families stay unresolved"),
    });
    true
}

/// Stop only after repeated connection failures; fixture traps do not exhaust this budget.
pub(super) const fn exhausted_connections(consecutive_failures: usize) -> bool {
    consecutive_failures >= 3
}

/// One session per distinct menu prevents field changes from racing each other.
pub(super) fn spawn(
    workers: &mut JoinSet<Result<engine::FamilyResult, FailedWorker>>,
    builder: ClientBuilder,
    version: &'static str,
    plan: (MenuFamily, BTreeSet<String>),
    metadata: &FamilyMetadata,
    resource_locks: &resource_locks::ResourceLocks,
) {
    let metadata = *metadata;
    let resource_locks = resource_locks.clone();
    // The guest has already passed readiness; do not repeat startup-length retries for every family.
    let builder = builder
        .with_connect_retry_timeout(Duration::from_secs(10))
        .with_connect_attempt_timeout(Duration::from_secs(3));
    workers.spawn(async move {
        let _resource_guard = resource_locks.acquire(plan.0).await;
        let client = match Client::connect(builder).await {
            Ok(client) => client,
            Err(error) => {
                return Err(FailedWorker {
                    plan,
                    error: error.into(),
                });
            }
        };
        Ok(super::super::replay::capture_scope(
            format!("menu:{}", plan.0.menu()),
            Box::pin(engine::run(&client, version, plan.0, &plan.1, &metadata)),
        )
        .await)
    });
}

/// Prefer the most unresolved operations, without transferring evidence across releases.
pub(super) fn plans(
    version: &str,
    prior: Option<&SchemaAuditReport>,
    families: &BTreeSet<MenuFamily>,
) -> VecDeque<(MenuFamily, BTreeSet<String>)> {
    let mut completed = verified_paths(version, prior);
    let failures = retained_failures(version, prior);
    completed.extend(
        prior
            .into_iter()
            .flat_map(|report| &report.inventories)
            .filter(|inventory| inventory.router_os_version == version)
            .flat_map(|inventory| &inventory.commands)
            .filter(|entry| unavailable_in_enabled_profile(version, entry))
            .map(|entry| entry.command.clone()),
    );
    let mut plans: Vec<_> = families
        .iter()
        .filter_map(|family| {
            let pending: BTreeSet<_> = family
                .operations()
                .into_iter()
                .filter(|operation| {
                    let path = family.operation_path(operation);
                    !completed.contains(&path) || failures.contains(&path) || failures.contains(family.menu())
                })
                .map(str::to_owned)
                .collect();
            (!pending.is_empty()).then_some((*family, pending))
        })
        .collect();
    plans.sort_by(|left, right| right.1.len().cmp(&left.1.len()).then(left.0.cmp(&right.0)));
    plans.into()
}

/// A disabled v6 package's missing parent is a prerequisite, not absence in the enabled profile.
pub(super) fn unavailable_in_enabled_profile(version: &str, entry: &CommandCoverage) -> bool {
    let CommandExercise::Unavailable(failure) = &entry.exercise else {
        return false;
    };
    !(version.starts_with("6.")
        && entry.command.starts_with("/ipv6/")
        && failure.kind == CommandFailureKind::Unsupported
        && failure.message.ends_with("no such command prefix"))
}
