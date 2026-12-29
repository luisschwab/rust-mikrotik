// SPDX-License-Identifier: MIT OR Apache-2.0

//! Incremental menu-family auditing: one owned guest, multiple independent API sessions.
mod checkpoints;
mod dude;
mod engine;
mod family;
mod resource_grammar;
mod resource_locks;
mod retries;
mod startup;

mod planning;
use planning::inspect_resource_grammar;
use planning::serial_menu_plans;
use planning::validate;

mod workers;
use workers::plans;
use workers::record_failed_connection;
use workers::spawn;

mod verification;
use core::num::NonZeroUsize;
use std::collections::BTreeSet;
use std::io;

use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use serde::Serialize;
use tokio::task::JoinSet;
use tokio::time::Instant;
use verification::retained_failures;
use verification::verified;
use verification::verified_paths;

pub use self::family::MenuFamily;
use self::resource_grammar::SerialUnsetGrammar;
use self::retries::RetryPlans;
use super::SchemaAuditReport;
use super::checkpoint::Checkpoints;
use super::inventory::CommandCoverage;
use super::inventory::CommandInventory;
use super::inventory::DiscoveryStatus;
use crate::Error;
use crate::Result;

/// Command grammar obtained from the owned guest before parallel menu sessions.
#[derive(Clone, Copy, Default)]
struct FamilyMetadata {
    /// Explicit empty v6 CLI unset grammar, never inferred from an empty API reply.
    serial_empty_unset: bool,
    /// Exact legacy DHCP relay property grammar.
    serial_dhcp_relay: SerialUnsetGrammar,
    /// Exact legacy static DHCP lease property grammar.
    serial_dhcp_lease: SerialUnsetGrammar,
    /// Exact legacy DHCP client option clearing grammar.
    serial_dhcp_client: SerialUnsetGrammar,
    /// Exact legacy IPv6 route optional-field grammar.
    serial_ipv6_route: SerialUnsetGrammar,
    /// Exact legacy BGP instance optional-field grammar.
    serial_bgp_instance: SerialUnsetGrammar,
    /// Exact legacy hotspot profile timeout clearing grammar.
    serial_hotspot_profile: SerialUnsetGrammar,
    /// Exact single required VPLS-ID clearing grammar on legacy guests.
    serial_vpls: SerialUnsetGrammar,
    /// Exact v6 dot1x property grammar from the local console.
    serial_dot1x: SerialUnsetGrammar,
    /// Exact v6 serial forwarding property grammar from the local console.
    serial_remote: SerialUnsetGrammar,
    /// Exact v6 tunnel property grammar from the local console.
    serial_te: SerialUnsetGrammar,
    /// Exact v6 explicit path property grammar from the local console.
    serial_path: SerialUnsetGrammar,
    /// Exact v6 static LDP neighbor property grammar.
    serial_neighbor: SerialUnsetGrammar,
    /// Exact v6 local label binding property grammar.
    serial_local_binding: SerialUnsetGrammar,
    /// Exact v6 remote label binding property grammar.
    serial_remote_binding: SerialUnsetGrammar,
    /// Exact v6 OSPF instance optional property grammar.
    serial_ospf_instance: SerialUnsetGrammar,
    /// Release-local legacy OSPF and RIP unset grammars.
    serial_routing_children: [SerialUnsetGrammar; 4],
    /// Independent native v6 property grammars for the legacy clearing cohort.
    serial_legacy_clearing: [SerialUnsetGrammar; family::legacy_clearing::COUNT],
}

/// Select implemented families and bound concurrent independent menu sessions.
#[derive(Debug, Clone)]
pub struct MenuBatchOptions {
    /// Distinct menus selected for this batch.
    families: BTreeSet<MenuFamily>,
    /// Maximum simultaneously active menu sessions.
    concurrency: NonZeroUsize,
    /// Optional atomic per-family completion storage.
    checkpoints: Option<Checkpoints>,
}

impl MenuBatchOptions {
    /// Audit every implemented family, with at most this many simultaneous sessions.
    #[must_use]
    pub fn new(concurrency: NonZeroUsize) -> Self {
        Self {
            families: MenuFamily::ALL.into_iter().collect(),
            concurrency,
            checkpoints: None,
        }
    }

    /// Persist each restored family before another family can fail or the run is interrupted.
    #[must_use]
    pub fn with_checkpoints(mut self, checkpoints: Checkpoints) -> Self {
        self.checkpoints = Some(checkpoints);
        self
    }

    /// Restrict the batch to these families, deduplicating identical menus.
    #[must_use]
    pub fn with_families(mut self, families: impl IntoIterator<Item = MenuFamily>) -> Self {
        self.families = families.into_iter().collect();
        self
    }
}

/// One family’s runtime measurements; configuration values are never retained.
#[derive(Debug, Clone, Serialize)]
pub struct FamilyStatistics {
    /// Menu contract executed in this guest.
    pub family: MenuFamily,
    /// API and verification elapsed time, excluding guest startup.
    pub elapsed_ms: f64,
    /// Actual API calls, including supporting reads and cleanup.
    pub api_calls: usize,
    /// Unique commands with populated reads or checked state changes.
    pub verified_commands: usize,
    /// Unique commands whose operation or postcondition failed.
    pub failed_commands: usize,
}

/// Throughput of a single version's incremental fixture batch.
#[derive(Debug, Clone, Serialize)]
pub struct MenuBatchStatistics {
    /// Exact catalog version tested.
    pub router_os_version: String,
    /// Guest startup and initial API connection time.
    pub boot_ms: f64,
    /// Concurrent batch wall time, including cleanup.
    pub probe_ms: f64,
    /// Newly verified unique command/version entries relative to the supplied report.
    pub newly_verified_commands: usize,
    /// Newly verified entries per minute, including guest startup.
    pub newly_verified_per_minute: f64,
    /// Per-family actual calls and elapsed times.
    pub families: Vec<FamilyStatistics>,
}

/// Normal schema evidence plus independent throughput measurements.
#[derive(Debug)]
pub struct MenuBatchReport {
    /// Field-name-only evidence, compatible with the existing aggregate and strict gate.
    pub report: SchemaAuditReport,
    /// Evidence loaded from restored family checkpoints, excluded from new-work metrics.
    pub resumed_evidence: SchemaAuditReport,
    /// Timing and unique-entry counts; unavailable commands are not counted as verified.
    pub statistics: MenuBatchStatistics,
}

/// Exercise unresolved operation families in one disposable single-guest scenario.
///
/// Each independent menu gets a separate API connection; dependent operations
/// within a menu remain sequential. Collection contracts change and delete
/// only newly created rows. Singleton contracts require an unconfigured fresh
/// guest and verify changed values and restoration. The optional same-version
/// report selects unresolved commands but
/// never substitutes another release's evidence. A fully resolved selection
/// returns without booting a guest. Configuration-reset and reboot operations
/// remain in their separate lifecycle workflow.
///
/// # Errors
///
/// Returns invalid configuration, startup, or worker-join failures. Endpoint,
/// decoding, state, and cleanup failures remain alongside successful evidence.
pub async fn audit_menu_batch_schema(
    config: &ScenarioConfig,
    prior: Option<&SchemaAuditReport>,
    options: &MenuBatchOptions,
) -> Result<MenuBatchReport> {
    validate(config, options)?;
    let version = config.devices[0].version.as_str();
    let mut pending = plans(version, prior, &options.families);
    let mut result = empty_report(version);
    checkpoints::resume(
        version,
        options,
        &mut pending,
        &mut result.report,
        &mut result.resumed_evidence,
    )?;
    if pending.is_empty() {
        return Ok(result);
    }
    let serial_menus = serial_menu_plans(version, &pending);
    let inspect_serial_unset = !serial_menus.is_empty();
    let mut owned_config = config.clone();
    owned_config.devices[0].serial_console |= inspect_serial_unset;
    let boot = Instant::now();
    let scenario = Box::pin(Scenario::spawn(&owned_config)).await?;
    let guest = scenario
        .device(&config.devices[0].name)
        .ok_or_else(|| Error::Io(io::Error::other("owned menu-batch guest missing")))?;
    let (client, package_entries) = startup::client(guest, version, &pending, &mut result.report).await?;
    if !dude::prepare(&client, version, &pending, &config.devices[0].name, &mut result.report).await {
        return Ok(result);
    }
    let metadata = if inspect_serial_unset {
        let socket = guest
            .serial_socket()
            .ok_or_else(|| Error::Io(io::Error::other("owned serial socket missing")))?;
        inspect_resource_grammar(&client, socket.to_path_buf(), &serial_menus).await?
    } else {
        FamilyMetadata::default()
    };
    result.statistics.boot_ms = boot.elapsed().as_secs_f64() * 1000.0;
    let probe = Instant::now();
    let mut workers = JoinSet::new();
    let resource_locks = resource_locks::ResourceLocks::default();
    let mut commands = Vec::new();
    let mut consecutive_connection_failures = 0;
    let mut retries = RetryPlans::default();
    for _ in 0..options.concurrency.get() {
        if let Some(plan) = pending.pop_front() {
            spawn(
                &mut workers,
                client.config().clone(),
                version,
                plan,
                &metadata,
                &resource_locks,
            );
        }
    }
    while let Some(completed) = workers.join_next().await {
        match completed.map_err(|error| Error::Io(io::Error::other(error)))? {
            Ok(family) => {
                consecutive_connection_failures = 0;
                checkpoints::save(config, options, &family)?;
                result.report.merge(family.report);
                commands.extend(family.commands);
                result.statistics.families.push(family.statistics);
            }
            Err(failed) => {
                consecutive_connection_failures += 1;
                let exhausted = usize::from(!retries.requeue(failed.plan, &mut pending));
                if record_failed_connection(
                    &mut result.report,
                    config,
                    &failed.error,
                    consecutive_connection_failures,
                    pending.len() + workers.len() + exhausted,
                ) {
                    workers.abort_all();
                    break;
                }
            }
        }
        if let Some(plan) = pending.pop_front() {
            spawn(
                &mut workers,
                client.config().clone(),
                version,
                plan,
                &metadata,
                &resource_locks,
            );
        }
    }
    result.statistics.probe_ms = probe.elapsed().as_secs_f64() * 1000.0;
    finish_statistics(&mut result.statistics, &commands, version, prior);
    commands.extend(package_entries);
    finish_inventory(&mut result.report, config, commands);
    Ok(result)
}

/// Start with no execution evidence and zero timings.
fn empty_report(version: &str) -> MenuBatchReport {
    MenuBatchReport {
        report: SchemaAuditReport::default(),
        resumed_evidence: SchemaAuditReport::default(),
        statistics: MenuBatchStatistics {
            router_os_version: version.into(),
            boot_ms: 0.0,
            probe_ms: 0.0,
            newly_verified_commands: 0,
            newly_verified_per_minute: 0.0,
            families: Vec::new(),
        },
    }
}

/// Retain the complete version-local inventory after every worker has finished cleanup.
fn finish_inventory(report: &mut SchemaAuditReport, config: &ScenarioConfig, commands: Vec<CommandCoverage>) {
    report.inventories.push(CommandInventory {
        router: config.devices[0].name.clone(),
        router_os_version: config.devices[0].version.as_str().into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands,
    });
    group_menu_inventories(report);
}

/// A batch owns one guest. Its family checkpoints split that guest's inventory
/// across files, but each command record must survive even when paths overlap.
fn group_menu_inventories(report: &mut SchemaAuditReport) {
    report.inventories.dedup_by(|next, first| {
        if next.router != first.router
            || next.router_os_version != first.router_os_version
            || next.discovery != first.discovery
            || next.discovery_failures != first.discovery_failures
        {
            return false;
        }
        first.commands.append(&mut next.commands);
        true
    });
    for inventory in &mut report.inventories {
        inventory
            .commands
            .sort_by(|left, right| left.command.cmp(&right.command));
    }
}

/// Count unique fresh successes after all independent workers have returned.
fn finish_statistics(
    statistics: &mut MenuBatchStatistics,
    commands: &[CommandCoverage],
    version: &str,
    prior: Option<&SchemaAuditReport>,
) {
    statistics.families.sort_by_key(|family| family.family);
    let previous = verified_paths(version, prior);
    let newly_verified: BTreeSet<_> = commands
        .iter()
        .filter(|entry| verified(entry) && !previous.contains(&entry.command))
        .map(|entry| &entry.command)
        .collect();
    statistics.newly_verified_commands = newly_verified.len();
    let elapsed_ms = statistics.boot_ms + statistics.probe_ms;
    if elapsed_ms > 0.0 {
        statistics.newly_verified_per_minute = newly_verified.iter().map(|_| 1.0).sum::<f64>() * 60000.0 / elapsed_ms;
    }
}

#[cfg(test)]
mod tests;
