// SPDX-License-Identifier: MIT OR Apache-2.0

//! Scenario discovery and isolated guest scheduling.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::io;
use std::path::Path;
use std::sync::Arc;

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::MikrotikDConfig;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use tokio::task::JoinSet;
use tracing::warn;

use super::SCHEMA_AUDIT_CONCURRENCY;
use super::SchemaAuditReport;
use super::SchemaTargetFailure;
use super::audit_target_schema;
use super::fixture_reads;
use super::inventory::CommandExercise;
use super::inventory::CommandInventory;
use super::inventory::CommandOrigin;
use super::inventory::DiscoveryStatus;
use super::inventory::attach_traffic_generation_activation;
use super::inventory::audit_fixture_inventory;
use super::inventory::audit_inventory;
use super::inventory::probe_lifecycle;
use super::lifecycle;
use crate::Error;
use crate::Result;

/// Audit every router declared by a CHR scenario manifest.
///
/// Routers are booted independently in a bounded pool. Topology links are not
/// needed for response-field coverage, and isolation prevents one failed link
/// peer from terminating other guests. Bootstrap references to topology-only
/// Ethernet interfaces are redirected to the management interface.
/// Modeled menus populated by bootstrap `add` and `set` commands must return
/// nonempty response evidence; failures and empty responses are coverage gaps.
///
/// # Errors
///
/// Returns an error when the manifest cannot be read or a worker cannot be joined.
/// Guest startup, bootstrap and required-collection failures are retained in the report.
pub async fn audit_scenario_schema(path: impl AsRef<Path>) -> Result<SchemaAuditReport> {
    audit_scenario(path.as_ref(), false, None, false).await
}

/// Audit asserted fixture print rows without discovery or mutation probes.
///
/// This fast path is useful when a configured menu can interrupt the API during
/// generic mutation probing. It still boots a fresh guest and checks every
/// bootstrap assertion before recording raw field names.
///
/// # Errors
///
/// Returns an error when the manifest cannot be read or a worker cannot be joined.
/// Guest startup, bootstrap, and raw-read failures remain in the report.
pub async fn audit_scenario_schema_fixture_only(path: impl AsRef<Path>) -> Result<SchemaAuditReport> {
    audit_scenario(path.as_ref(), false, None, true).await
}

/// Audit reboot, configuration reset, and shutdown on fresh disposable CHR guests.
///
/// Uses the manifest's versions and host settings, with clean guest configuration
/// rather than its bootstrap commands. Each transition requires a checked guest
/// state; shutdown additionally requires a successful QEMU process exit.
///
/// # Errors
///
/// Returns an error when the manifest cannot be read. Guest and lifecycle probe
/// failures are retained in the returned report alongside successful versions.
pub async fn audit_scenario_schema_lifecycle_only(path: impl AsRef<Path>) -> Result<SchemaAuditReport> {
    lifecycle::audit_scenario(path.as_ref()).await
}

/// Audit typed responses, discover console metadata, and probe finite read commands.
///
/// V7 guests run first so their discovered paths can be labeled as candidates
/// on versions without console introspection. Mutation probes use only rows
/// seeded by this audit; other mutations remain visible as fixture gaps.
///
/// # Errors
///
/// Returns an error when the manifest cannot be read or a worker cannot be joined.
/// Guest, discovery and raw read failures remain in the report.
pub async fn audit_scenario_schema_with_discovery(path: impl AsRef<Path>) -> Result<SchemaAuditReport> {
    audit_scenario(path.as_ref(), true, None, false).await
}

/// Audit fresh CHR guests while reusing complete v6 command syntax from the same catalog release.
///
/// The returned inventories mark metadata as reused. Every configured call,
/// typed response, finite read, getter, and mutation probe runs against the
/// fresh guest; no prior execution result is carried forward.
///
/// # Errors
///
/// Returns an error when a v6 release has no complete cached command tree, or
/// when the manifest or a worker fails. Guest-local failures remain in the report.
pub async fn audit_scenario_schema_with_discovery_cache(
    path: impl AsRef<Path>,
    prior: &SchemaAuditReport,
) -> Result<SchemaAuditReport> {
    audit_scenario(path.as_ref(), true, Some(prior), false).await
}

/// Run the version families in order while bounding concurrent guests.
async fn audit_scenario(
    path: &Path,
    discover: bool,
    cached: Option<&SchemaAuditReport>,
    fixture_only: bool,
) -> Result<SchemaAuditReport> {
    let scenario_conf = ScenarioConfig::read(path)?;
    let mut cached_by_version = BTreeMap::<RouterOsVersion, Arc<CommandInventory>>::new();
    if let Some(cached) = cached {
        for inventory in &cached.inventories {
            if reusable_discovery(inventory)
                && let Ok(version) = inventory.router_os_version.parse()
            {
                cached_by_version
                    .entry(version)
                    .or_insert_with(|| Arc::new(inventory.clone()));
            }
        }
        for device in scenario_conf
            .devices
            .iter()
            .filter(|device| device.version.as_str().starts_with("6."))
        {
            if !cached_by_version.contains_key(&device.version) {
                return Err(Error::Io(io::Error::other(format!(
                    "RouterOS {} has no complete cached command tree",
                    device.version.as_str()
                ))));
            }
        }
    }
    let mut report = SchemaAuditReport::default();
    for legacy in [false, true] {
        let candidates = Arc::new(command_candidates(
            cached
                .into_iter()
                .flat_map(|prior| &prior.inventories)
                .chain(&report.inventories),
        ));
        let mut pending = scenario_conf
            .devices
            .iter()
            .filter(|config| config.version.as_str().starts_with("6.") == legacy)
            .map(|config| IsolatedAuditInput {
                config: isolate_topology_interfaces(config.clone())
                    .with_serial_console(discover && legacy && cached.is_none()),
                allow_software_emulation: scenario_conf.allow_software_emulation,
                discover,
                fixture_only,
                candidates: Arc::clone(&candidates),
                cached: (legacy && discover)
                    .then(|| cached_by_version.get(&config.version).cloned())
                    .flatten(),
            })
            .collect::<VecDeque<_>>();
        let mut workers = JoinSet::new();
        for _ in 0..SCHEMA_AUDIT_CONCURRENCY {
            if let Some(input) = pending.pop_front() {
                spawn_audit_worker(&mut workers, input);
            }
        }
        while let Some(result) = workers.join_next().await {
            report.merge(result.map_err(|error| Error::Io(io::Error::other(error)))??);
            if let Some(input) = pending.pop_front() {
                spawn_audit_worker(&mut workers, input);
            }
        }
    }

    Ok(report)
}

/// Repeated cache reuse preserves complete discovery, but never hides discovery failures.
pub(super) fn reusable_discovery(inventory: &CommandInventory) -> bool {
    matches!(inventory.discovery, DiscoveryStatus::Complete | DiscoveryStatus::Reused)
        && inventory.discovery_failures.is_empty()
}

/// Borrow syntax across all cached releases, including aliases proved by fixtures.
/// These paths remain candidates on the receiving guest; no execution outcome,
/// response fields, or unsupported status is inherited from another release.
pub(super) fn command_candidates<'a>(
    inventories: impl IntoIterator<Item = &'a CommandInventory>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut candidates = BTreeMap::<String, BTreeSet<String>>::new();
    for entry in inventories.into_iter().flat_map(|inventory| &inventory.commands) {
        let executed = matches!(
            entry.exercise,
            CommandExercise::Bootstrap { calls: 1.. }
                | CommandExercise::Read { .. }
                | CommandExercise::Sampled { rows: 1.. }
                | CommandExercise::ProbedMutation { assertions: 1.. }
        );
        if entry.origin == CommandOrigin::Discovered || executed {
            candidates
                .entry(entry.command.clone())
                .or_default()
                .extend(entry.arguments.iter().cloned());
        }
    }
    candidates
}

/// One router prepared for a link-free audit run.
pub(super) struct IsolatedAuditInput {
    /// Router and bootstrap configuration.
    config: MikrotikDConfig,
    /// Whether the manifest allows software emulation.
    allow_software_emulation: bool,
    /// Whether to discover and exercise the exposed command surface.
    discover: bool,
    /// Probe only asserted fixture print commands.
    fixture_only: bool,
    /// Command paths discovered on versions with introspection.
    candidates: Arc<BTreeMap<String, BTreeSet<String>>>,
    /// Complete syntax from a prior audit of this exact `RouterOS` version.
    cached: Option<Arc<CommandInventory>>,
}

/// Spawn one owned, isolated router audit task.
pub(super) fn spawn_audit_worker(workers: &mut JoinSet<Result<SchemaAuditReport>>, input: IsolatedAuditInput) {
    workers.spawn(async move {
        Ok(match audit_guest(&input).await {
            Ok(report) => report,
            Err(error) => {
                warn!(router = %input.config.name, version = input.config.version.as_str(), %error, "guest schema audit failed");
                SchemaAuditReport {
                    target_failures: vec![SchemaTargetFailure {
                        router_os_version: input.config.version.as_str().to_owned(),
                        router: input.config.name.clone(),
                        message: error.to_string(),
                    }],
                    ..SchemaAuditReport::default()
                }
            },
        })
    });
}

/// Keep one guest and its API target alive until all probes have finished.
pub(super) async fn audit_guest(input: &IsolatedAuditInput) -> Result<SchemaAuditReport> {
    let version = input.config.version.as_str();
    let scenario_conf = ScenarioConfig::new(format!("schema-audit-{}", input.config.name))
        .with_software_emulation(input.allow_software_emulation)
        .with_device(&input.config);
    let mut scenario = Scenario::spawn(&scenario_conf).await?;
    let target = scenario
        .targets()
        .into_iter()
        .next()
        .ok_or_else(|| Error::Io(io::Error::other("isolated schema-audit scenario has no target")))?;
    let mut report = audit_target_schema(&target, input.config.version).await?;
    let bootstrap_responses = scenario
        .device(&input.config.name)
        .map_or(&[][..], MikrotikD::bootstrap_response_audits);
    // Removed fixture rows were strictly decoded while they existed. Merge
    // that evidence before checking the final (possibly empty) snapshot.
    report.merge(fixture_reads::bootstrap_report(version, bootstrap_responses));
    report.check_configured_endpoints(&input.config);
    if !report.coverage_failures.is_empty() {
        // An optional print can fail during guest startup even after its
        // bootstrap succeeds. Retry the typed collection once so a transient
        // endpoint error does not discard valid configuration evidence.
        match audit_target_schema(&target, input.config.version).await {
            Ok(retry) => report.merge_configured_retry(retry, &input.config),
            Err(error) => report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.to_owned(),
                router: input.config.name.clone(),
                message: format!("configured endpoint retry failed: {error}"),
            }),
        }
    }
    report.merge(fixture_reads::audit_fixture_reads(&target, &input.config, bootstrap_responses).await);
    let traffic_generation_updated = scenario
        .device(&input.config.name)
        .is_some_and(MikrotikD::traffic_generation_update_applied);
    if input.fixture_only {
        let mut inventory = audit_fixture_inventory(&target, &input.config, &report).await?;
        attach_traffic_generation_activation(&mut inventory, traffic_generation_updated);
        report.inventories.push(inventory);
    } else if input.discover {
        let serial_socket = scenario.devices().first().and_then(MikrotikD::serial_socket);
        let mut inventory = audit_inventory(
            &target,
            &input.config,
            &report,
            &input.candidates,
            serial_socket,
            input.cached.as_deref(),
        )
        .await?;
        let guest = scenario.device_mut(&input.config.name).ok_or_else(|| {
            Error::Io(io::Error::other(
                "isolated audit guest is missing during lifecycle verification",
            ))
        })?;
        probe_lifecycle(guest, &mut inventory).await;
        attach_traffic_generation_activation(&mut inventory, traffic_generation_updated);
        report.inventories.push(inventory);
    }
    Ok(report)
}

/// Provide the stress topology's ether2–ether4 as private ports, preserving every wire value.
pub(super) fn isolate_topology_interfaces(config: MikrotikDConfig) -> MikrotikDConfig {
    // Rewriting interface names also changed arbitrary scripts/credentials and left
    // assertions inconsistent. Private ports preserve the actual fixture configuration.
    let ports = config.isolated_ethernet_ports().max(AUDIT_ISOLATED_PORTS);
    config.with_isolated_ethernet_ports(ports)
}

/// The shared stress topology addresses up to ether4 after management ether1.
pub(super) const AUDIT_ISOLATED_PORTS: u8 = 3;
