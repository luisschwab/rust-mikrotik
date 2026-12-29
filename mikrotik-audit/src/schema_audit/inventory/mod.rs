// SPDX-License-Identifier: MIT OR Apache-2.0

//! Discover console metadata and probe finite read commands on disposable CHRs.

mod discovery;
mod evidence;
mod lifecycle;
mod mutation;
mod report;
mod root_helpers;
mod scalar;
mod serial_discovery;
use evidence::deliberately_removed;
#[cfg(test)]
use evidence::inferred_remove_path;
use evidence::merge_pre_discovery_evidence;
use evidence::seed_bootstrap_commands;

mod discovery_session;
#[cfg(test)]
use discovery_session::ConfigRowCounts;
use discovery_session::changed_configured_row_counts;
use discovery_session::discover_with_temporary_user;
use discovery_session::read_config_row_counts;

mod reads;
use reads::finite_read_attributes;
#[cfg(test)]
use reads::print_priority;
use reads::probe_drifting_v6_menus;
use reads::probe_monitor;
use reads::probe_prints_and_getters;
use reads::record_console_inspect;

mod getters;
use getters::audit_owned_row;
#[cfg(test)]
use getters::getter_number;
use getters::probe_get;

mod classification;
use core::num::NonZeroUsize;
use core::result::Result as CoreResult;
use core::time::Duration;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;

pub(super) use classification::empty_coverage;
#[cfg(test)]
use classification::fixture_requirement;
use classification::record_read;
pub(super) use lifecycle::probe_lifecycle;
use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::Protocol;
use mikrotik_client::commands::PrintCommand;
use mikrotik_common::row::Row;
use mikrotik_crawler::DEFAULT_CONNECT_TIMEOUT;
use mikrotik_crawler::builder_from_target;
use mikrotik_qemu_runner::MikrotikDConfig;
use mikrotik_types::target::DeviceTarget;
pub use report::ArgumentProbeFailure;
pub use report::CommandCoverage;
pub use report::CommandExercise;
pub use report::CommandFailure;
pub use report::CommandFailureKind;
pub use report::CommandInventory;
pub use report::CommandOrigin;
pub use report::DiscoveryStatus;
pub use report::FixtureRequirement;
pub use report::PropertyProbeFailure;
pub(super) use serial_discovery::LocalPropertyGrammar;
pub(super) use serial_discovery::getter_grammars as serial_getter_grammars;
pub(super) use serial_discovery::unset_grammars as serial_unset_grammars;
use tokio::time::timeout;

use self::root_helpers::probe_pure_root_commands;
pub(super) use self::root_helpers::root_value_fixture;
use super::SchemaAuditReport;
use super::directory::absent_menu;
use crate::Result;

/// Give busy emulated v6 guests enough time for no-op setter/readback probes;
/// timed-out clients are replaced before reuse.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Retain completed bootstrap evidence and replay only asserted fixture print commands.
pub(super) async fn audit_fixture_inventory(
    target: &DeviceTarget,
    config: &MikrotikDConfig,
    typed: &SchemaAuditReport,
) -> Result<CommandInventory> {
    let mut probe = Probe::connect(target).await?;
    let mut commands = executed_fixture_commands(config);
    for entry in commands.values_mut() {
        attach_fixture_observation(entry, typed, config.version.as_str());
        if entry.command.ends_with("/print") {
            record_read(entry, probe.call(&entry.command, &[]).await);
        }
    }
    Ok(CommandInventory {
        router: config.name.clone(),
        router_os_version: config.version.as_str().to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: commands.into_values().collect(),
    })
}

/// Attach actual typed response evidence without replaying a state-changing command.
fn attach_fixture_observation(entry: &mut CommandCoverage, typed: &SchemaAuditReport, version: &str) {
    if let Some(observation) = typed
        .observations
        .iter()
        .find(|observation| observation.router_os_version == version && observation.command == entry.command)
    {
        entry.model = Some(observation.model.clone());
        entry.modeled_fields.clone_from(&observation.modeled_fields);
        entry.observed_fields.clone_from(&observation.observed_fields);
        entry.unobserved_model_fields = entry
            .modeled_fields
            .difference(&entry.observed_fields)
            .cloned()
            .collect();
    }
}

/// Record an actual update confirmed by the runner's typed post-power-cycle read.
/// An image whose flag was already enabled supplies no update-call evidence.
pub(super) fn attach_traffic_generation_activation(inventory: &mut CommandInventory, applied: bool) {
    if !applied {
        return;
    }
    let command = "/system/device-mode/update";
    let index = inventory
        .commands
        .iter()
        .position(|entry| entry.command == command)
        .unwrap_or_else(|| {
            let index = inventory.commands.len();
            inventory
                .commands
                .push(empty_coverage(command.to_owned(), CommandOrigin::Fixture));
            index
        });
    // This index either belonged to an existing entry or was allocated above.
    let entry = &mut inventory.commands[index];
    entry.bootstrap_calls += 1;
    entry.assertions += 1;
    entry.arguments.insert("traffic-gen".to_owned());
    entry.verified_arguments.insert("traffic-gen".to_owned());
    entry.exercise = CommandExercise::Bootstrap {
        calls: entry.bootstrap_calls,
    };
    inventory
        .commands
        .sort_by(|left, right| left.command.cmp(&right.command));
}

/// Include executed setup commands, excluding inferred candidates and unasserted prints.
fn executed_fixture_commands(config: &MikrotikDConfig) -> BTreeMap<String, CommandCoverage> {
    let mut commands = BTreeMap::new();
    seed_bootstrap_commands(&mut commands, config);
    commands
        .retain(|command, entry| entry.bootstrap_calls > 0 && (!command.ends_with("/print") || entry.assertions > 0));
    commands
}

/// Probe one configured guest, preserving unavailable and unexercised commands.
pub(super) async fn audit_inventory(
    target: &DeviceTarget,
    config: &MikrotikDConfig,
    typed: &SchemaAuditReport,
    candidates: &BTreeMap<String, BTreeSet<String>>,
    serial_socket: Option<&Path>,
    cached: Option<&CommandInventory>,
) -> Result<CommandInventory> {
    let mut probe = Probe::connect(target).await?;
    if let Some(cached) = cached {
        let inventory = reuse_discovered_tree(config, cached);
        return Ok(probe_known_commands(
            &mut probe,
            config,
            typed,
            candidates,
            inventory,
            DiscoveryStatus::Unsupported,
            true,
        )
        .await);
    }
    let inventory = discovery::discover(&mut probe, config).await;
    let api_discovery = inventory.discovery;
    if api_discovery == DiscoveryStatus::Unsupported
        && let Some(socket) = serial_socket
    {
        // V6 serial help can outlive rows created at bootstrap. Exercise
        // known paths first, then union that evidence with the complete
        // local command tree and its later probes.
        let rows_before = read_config_row_counts(&mut probe).await;
        let before = probe_known_commands(&mut probe, config, typed, candidates, inventory, api_discovery, false).await;
        let rows_after = read_config_row_counts(&mut probe).await;
        let discovered = discover_with_temporary_user(&mut probe, config, socket).await;
        let after = probe_known_commands(&mut probe, config, typed, candidates, discovered, api_discovery, true).await;
        let drifted = changed_configured_row_counts(rows_before, rows_after)
            .into_iter()
            .filter(|command| !deliberately_removed(&before, command))
            .collect::<Vec<_>>();
        let mut merged = merge_pre_discovery_evidence(before, after);
        for command in drifted {
            merged.discovery_failures.push(CommandFailure {
                command: command.to_owned(),
                kind: CommandFailureKind::ValueMismatch,
                message: "configured rows changed or could not be verified during pre-discovery probes".to_owned(),
            });
        }
        if !merged.discovery_failures.is_empty() {
            merged.discovery = DiscoveryStatus::Incomplete;
        }
        return Ok(merged);
    }
    Ok(probe_known_commands(&mut probe, config, typed, candidates, inventory, api_discovery, true).await)
}

/// Carry forward command paths and syntax, never prior execution outcomes.
fn reuse_discovered_tree(config: &MikrotikDConfig, cached: &CommandInventory) -> CommandInventory {
    let commands = cached
        .commands
        .iter()
        .map(|entry| {
            let mut fresh = empty_coverage(entry.command.clone(), entry.origin);
            fresh.arguments.clone_from(&entry.arguments);
            fresh.readable_properties.clone_from(&entry.readable_properties);
            fresh.unsettable_properties.clone_from(&entry.unsettable_properties);
            fresh
        })
        .collect();
    CommandInventory {
        router: config.name.clone(),
        router_os_version: config.version.as_str().to_owned(),
        discovery: DiscoveryStatus::Reused,
        discovery_failures: Vec::new(),
        commands,
    }
}

/// Exercise known paths, removing only the two short-lived v6 fixture families
/// before serial discovery; other rows stay available for v6-only commands.
async fn probe_known_commands(
    probe: &mut Probe<'_>,
    config: &MikrotikDConfig,
    typed: &SchemaAuditReport,
    candidates: &BTreeMap<String, BTreeSet<String>>,
    mut inventory: CommandInventory,
    api_discovery: DiscoveryStatus,
    remove_fixture_rows: bool,
) -> CommandInventory {
    let local = inventory
        .commands
        .iter()
        .filter(|entry| entry.origin == CommandOrigin::Discovered)
        .map(|entry| entry.command.clone())
        .collect::<BTreeSet<_>>();
    let mut commands = inventory
        .commands
        .into_iter()
        .map(|entry| (entry.command.clone(), entry))
        .collect::<BTreeMap<_, _>>();
    for (command, arguments) in candidates {
        let entry = commands
            .entry(command.clone())
            .or_insert_with(|| empty_coverage(command.clone(), CommandOrigin::Candidate));
        entry.arguments.extend(arguments.iter().cloned());
    }
    for command in PrintCommand::all().into_iter().map(|command| command.to_string()) {
        commands
            .entry(command.clone())
            .or_insert_with(|| empty_coverage(command, CommandOrigin::Candidate));
    }
    seed_bootstrap_commands(&mut commands, config);
    let priority_prints = config
        .bootstrap
        .iter()
        .filter_map(|entry| {
            entry
                .command
                .strip_suffix("/add")
                .or_else(|| entry.command.strip_suffix("/set"))
        })
        .map(|menu| format!("{menu}/print"))
        .collect::<BTreeSet<_>>();
    let early_samples = if remove_fixture_rows {
        BTreeMap::new()
    } else {
        probe_drifting_v6_menus(probe, &mut commands, typed).await
    };
    let mut samples = probe_prints_and_getters(
        probe,
        &mut commands,
        &local,
        typed,
        (!remove_fixture_rows).then_some(&priority_prints),
        early_samples,
    )
    .await;
    if !remove_fixture_rows {
        // On affected v6 CHRs, fixture rows can disappear while the remaining
        // finite reads and bounded monitors are running.
        probe_isolated_mutations(probe, &mut commands, &mut samples, mutation::Cleanup::Preserve).await;
    }
    for entry in commands.values_mut() {
        if matches!(
            entry.exercise,
            CommandExercise::NeedsFixture(FixtureRequirement::Hardware)
        ) {
            continue;
        }
        if !matches!(
            entry.exercise,
            CommandExercise::NeedsFixture(_) | CommandExercise::Bootstrap { .. }
        ) {
            continue;
        }
        let response = if let Some(attributes) = finite_read_attributes(&entry.command, entry.origin) {
            Some(probe.call(&entry.command, attributes).await)
        } else if entry.command.ends_with("/get") {
            probe_get(probe, entry, &samples).await
        } else {
            None
        };
        if let Some(response) = response {
            record_read(entry, response);
        }
    }
    for entry in commands
        .values_mut()
        .filter(|entry| entry.command.ends_with("/monitor") || entry.command == "/interface/monitor-traffic")
    {
        if matches!(entry.exercise, CommandExercise::NeedsFixture(requirement) if requirement != FixtureRequirement::Hardware)
        {
            probe_monitor(probe, entry, &samples).await;
        }
    }
    probe_pure_root_commands(probe, &mut commands).await;
    if remove_fixture_rows {
        probe_isolated_mutations(
            probe,
            &mut commands,
            &mut samples,
            mutation::Cleanup::for_release(config.version.as_str()),
        )
        .await;
    }
    record_console_inspect(&mut commands, api_discovery, probe.inspections);
    classify_missing_directory_candidates(&mut commands);
    inventory.commands = commands.into_values().collect();
    inventory
}

/// A missing menu directory also excludes its untested candidate children.
/// Keep this inference narrow: a rejected `print` command alone does not prove
/// the menu absent, but `RouterOS`'s explicit directory error does.
fn classify_missing_directory_candidates(commands: &mut BTreeMap<String, CommandCoverage>) {
    let missing_menus = commands
        .values()
        .filter_map(|entry| match &entry.exercise {
            CommandExercise::Unavailable(failure) => absent_menu(&entry.command, failure),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    for entry in commands.values_mut() {
        if entry.origin != CommandOrigin::Candidate
            || !matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(requirement) if requirement != FixtureRequirement::Hardware
            )
        {
            continue;
        }
        let Some((menu, _)) = entry.command.rsplit_once('/') else {
            continue;
        };
        if missing_menus.contains(menu) {
            entry.exercise = CommandExercise::Unavailable(CommandFailure {
                command: entry.command.clone(),
                kind: CommandFailureKind::Unsupported,
                message: format!("{menu}/print reported no such command or directory"),
            });
        }
    }
}

/// Keep 802.1X server toggles off the sole management Ethernet NIC in isolated CHRs.
/// The configured row remains available to getters and typed reads; its
/// enable/set/remove commands need a separate non-management NIC fixture.
async fn probe_isolated_mutations(
    probe: &mut Probe<'_>,
    commands: &mut BTreeMap<String, CommandCoverage>,
    samples: &mut BTreeMap<String, PrintSample>,
    cleanup: mutation::Cleanup,
) {
    let protected = samples.remove("/interface/dot1x/server");
    mutation::probe_mutations(probe, commands, samples, cleanup).await;
    if let Some(sample) = protected {
        samples.insert("/interface/dot1x/server".to_owned(), sample);
    }
}

/// Representative values used only while probing, never serialized.
struct PrintSample {
    /// One row per available property, so optional fields on later rows count.
    fields: BTreeMap<String, FieldSample>,
    /// A populated row used to probe metadata properties absent from `print`.
    row_id: Option<String>,
    /// Only rows seeded by this audit, retained in memory for bounded mutations.
    fixture_rows: Vec<Row>,
    /// A settings row with no item ID, retained only for in-memory no-op probes.
    singleton_row: Option<Row>,
}

/// One printed value selected for a property-specific getter probe.
struct FieldSample {
    /// Internal row ID from the row that contained this property, if present.
    id: Option<String>,
    /// Printed value compared with `get` without retaining it in the report.
    value: String,
}

impl PrintSample {
    /// Recognize fixture rows in menus whose only stable ownership marker is
    /// the audit-created virtual interface named in the scenario manifest.
    fn from_menu_rows(menu: &str, rows: &[Row]) -> Self {
        let mut sample = Self::from_rows(rows);
        sample.fixture_rows.extend(
            rows.iter()
                .filter(|row| !mutation::is_fixture_row(row) && audit_owned_row(menu, row))
                .cloned(),
        );
        sample
    }

    /// Keep the first printed row for each property without storing it in the report.
    fn from_rows(rows: &[Row]) -> Self {
        let row_id = rows.iter().find_map(|row| row.get(".id").cloned());
        let mut fields = BTreeMap::new();
        for row in rows {
            for (property, value) in row {
                if property != ".id" {
                    fields.entry(property.clone()).or_insert_with(|| FieldSample {
                        id: row.get(".id").cloned(),
                        value: value.clone(),
                    });
                }
            }
        }
        let fixture_rows = rows
            .iter()
            .filter(|row| mutation::is_fixture_row(row))
            .cloned()
            .collect();
        let singleton_row = (rows.len() == 1 && !rows[0].contains_key(".id")).then(|| rows[0].clone());
        Self {
            fields,
            row_id,
            fixture_rows,
            singleton_row,
        }
    }

    /// A printed value allows equality checking; metadata-only properties still
    /// need a getter call to establish whether `RouterOS` returns a scalar.
    fn getter_properties(&self, entry: &CommandCoverage) -> BTreeSet<String> {
        self.fields.keys().chain(&entry.readable_properties).cloned().collect()
    }
}

/// One reconnectable API session for bounded raw probes.
struct Probe<'a> {
    /// Target used to reconnect after an interrupted command.
    target: &'a DeviceTarget,
    /// Current API connection, discarded after transport failures or timeouts.
    client: Option<Client>,
    /// Successful console metadata requests on this guest.
    inspections: usize,
}

/// Bound the entire TCP/login retry period, including reconnects after a timed-out
/// command. The client default retries for two minutes, which would multiply
/// across every remaining command when a fixture wedges the guest API.
async fn connect_probe_client(target: &DeviceTarget, budget: Duration) -> CoreResult<Client, ClientError> {
    Client::connect(
        builder_from_target(target, Protocol::Api, DEFAULT_CONNECT_TIMEOUT)
            .with_connect_retry_timeout(budget)
            .with_connect_attempt_timeout(budget.min(DEFAULT_CONNECT_TIMEOUT)),
    )
    .await
}

impl<'a> Probe<'a> {
    /// Establish the initial bounded API connection.
    async fn connect(target: &'a DeviceTarget) -> Result<Self> {
        let client = connect_probe_client(target, PROBE_TIMEOUT).await?;
        Ok(Self {
            target,
            client: Some(client),
            inspections: 0,
        })
    }

    /// Execute a bounded probe and reset interrupted protocol state before reuse.
    async fn call(
        &mut self,
        command: &str,
        attributes: &[(&str, Option<&str>)],
    ) -> CoreResult<Vec<Row>, CommandFailure> {
        if self.client.is_none() {
            self.client = Some(
                connect_probe_client(self.target, PROBE_TIMEOUT)
                    .await
                    .map_err(|error| failure(command, &error))?,
            );
        }
        let Some(client) = &self.client else {
            // The preceding successful connection always supplies a client.
            return Err(CommandFailure {
                command: command.to_owned(),
                kind: CommandFailureKind::Transport,
                message: "no probe connection".to_owned(),
            });
        };
        match timeout(PROBE_TIMEOUT, client.call_with_completion(command, attributes)).await {
            Ok(Ok(mut result)) => {
                if command == "/console/inspect" {
                    self.inspections += 1;
                }
                if !result.completion.is_empty() {
                    result.rows.push(result.completion);
                }
                Ok(result.rows)
            }
            Ok(Err(error)) => {
                let failure = failure(command, &error);
                if matches!(
                    failure.kind,
                    CommandFailureKind::Transport | CommandFailureKind::Timeout
                ) {
                    self.client = None;
                }
                Err(failure)
            }
            Err(_) => {
                self.client = None;
                Err(CommandFailure {
                    command: command.to_owned(),
                    kind: CommandFailureKind::Timeout,
                    message: format!("command exceeded {PROBE_TIMEOUT:?}"),
                })
            }
        }
    }

    /// Sample a stream without leaving its command active on the shared connection.
    async fn sample_stream(
        &mut self,
        command: &str,
        attributes: &[(&str, Option<&str>)],
    ) -> CoreResult<Vec<Row>, CommandFailure> {
        if self.client.is_none() {
            self.client = Some(
                connect_probe_client(self.target, PROBE_TIMEOUT)
                    .await
                    .map_err(|error| failure(command, &error))?,
            );
        }
        let Some(client) = &self.client else {
            return Err(CommandFailure {
                command: command.to_owned(),
                kind: CommandFailureKind::Transport,
                message: "no probe connection".to_owned(),
            });
        };
        match timeout(
            PROBE_TIMEOUT,
            client.sample_stream(command, attributes, Duration::from_secs(1), NonZeroUsize::MIN),
        )
        .await
        {
            Ok(Ok(rows)) => Ok(rows),
            Ok(Err(error)) => {
                let failure = failure(command, &error);
                if matches!(
                    failure.kind,
                    CommandFailureKind::Transport | CommandFailureKind::Timeout
                ) {
                    self.client = None;
                }
                Err(failure)
            }
            Err(_) => {
                self.client = None;
                Err(CommandFailure {
                    command: command.to_owned(),
                    kind: CommandFailureKind::Timeout,
                    message: format!("stream exceeded {PROBE_TIMEOUT:?}"),
                })
            }
        }
    }
}

/// Classify probe failures without converting unavailable endpoints to empty rows.
pub(super) fn failure(command: &str, error: &ClientError) -> CommandFailure {
    let kind = match error {
        ClientError::Timeout { .. } => CommandFailureKind::Timeout,
        ClientError::Login(_) => CommandFailureKind::Authentication,
        ClientError::PermissionDenied { .. } => CommandFailureKind::Permission,
        ClientError::UnsupportedCommand { .. } => CommandFailureKind::Unsupported,
        ClientError::Decode(_) => CommandFailureKind::Decoding,
        ClientError::Trap { .. } | ClientError::Fatal { .. } => CommandFailureKind::Trap,
        ClientError::Tls(_)
        | ClientError::Transport { .. }
        | ClientError::Connection { .. }
        | ClientError::ConnectionClosed { .. } => CommandFailureKind::Transport,
    };
    CommandFailure {
        command: command.to_owned(),
        kind,
        message: error.to_string(),
    }
}

#[cfg(test)]
mod tests;
