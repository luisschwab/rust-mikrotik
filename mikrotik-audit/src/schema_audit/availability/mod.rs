// SPDX-License-Identifier: MIT OR Apache-2.0

//! Incremental finite availability checks on fresh owned guests.
mod directories;
mod empty_get;
mod empty_get_serial;
mod empty_unset;
mod plans;
mod prerequisites;
mod root_traps;

use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use mikrotik_client::Client;
use mikrotik_client::ClientBuilder;
use mikrotik_client::RawCallResult;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use serde::Serialize;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio::time::timeout;
use tracing::info;

use self::plans::ProbeKind;
pub(in crate::schema_audit) use self::prerequisites::dude as prepare_owned_dude;
use super::SchemaAuditReport;
use super::SchemaTargetFailure;
use super::inventory::CommandCoverage;
use super::inventory::CommandExercise;
use super::inventory::CommandFailure;
use super::inventory::CommandFailureKind;
use super::inventory::CommandInventory;
use super::inventory::DiscoveryStatus;
use super::inventory::failure;
use super::inventory::root_value_fixture;
use crate::Error;
use crate::Result;

/// Same invalid selector as the existing candidate-item availability workflow.
const ABSENT_ID: &str = "*FFFFFFFF";
/// Bound every finite API call; an expired session is replaced before reuse.
const DEADLINE: Duration = Duration::from_secs(10);

/// Select one candidate strategy without ambiguous boolean combinations.
#[derive(Clone, Copy)]
enum Selection {
    /// General finite reads and absent-item availability.
    Availability,
    /// Pure fixed-input scalar helpers.
    RootValues,
    /// Paths absent from the exact version inventory.
    MissingCommands,
    /// Fresh grouped parent-directory probes for missing paths, including streams.
    MissingDirectories,
    /// Finite locally discovered commands outside the existing item/read probes.
    FiniteCommands,
    /// Exact empty property grammar and checked rejection.
    EmptyUnset,
    /// Finite getter completion on an empty table with exact property grammar.
    EmptyGet,
}

/// Separate a fresh invalid result from a session that needs replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    /// Positive evidence or an intentionally unresolved argument/item response.
    Completed,
    /// A finite result violates its fixture contract; keep the usable session.
    InvalidResult,
    /// A transport, authentication, or deadline failure requires a new session.
    SessionFailure,
}

/// Availability is distinct from fixture verification; argument traps remain open.
#[derive(Debug, Default, Serialize)]
pub struct AvailabilityStatistics {
    /// Exact version actually tested.
    pub router_os_version: String,
    /// Startup and probing wall time.
    pub elapsed_ms: f64,
    /// Actual candidate API calls.
    pub probes: usize,
    /// Explicit unsupported-command responses, not argument errors.
    pub unavailable: usize,
    /// Completed empty reads; populated untyped responses remain fixture gaps.
    pub empty_reads: usize,
    /// Checked empty-grammar rejections with unchanged owned collection reads.
    pub checked_rejections: usize,
    /// Fresh transport, authentication, deadline, or checked-result failures.
    pub failed: usize,
}

/// Incremental evidence plus call counts; no response values are saved.
#[derive(Debug)]
pub struct AvailabilityReport {
    /// Version-local command outcomes, compatible with the cross-version gate.
    pub report: SchemaAuditReport,
    /// Execution counters without configuration or payload values.
    pub statistics: AvailabilityStatistics,
}

/// Probe unresolved finite candidates on a fresh disposable guest.
///
/// Item operations always receive an absent ID, and never target existing rows.
/// Successful item calls and argument traps do not count as verified mutations.
/// Existing execution proof is skipped. Other versions contribute names and
/// argument metadata only. This is not a field decoder or a populated fixture.
///
/// # Errors
///
/// Returns configuration, startup, connection, and worker-join failures.
/// Individual command failures remain in the incremental report.
pub async fn audit_availability_schema(
    config: &ScenarioConfig,
    prior: &SchemaAuditReport,
    concurrency: NonZeroUsize,
) -> Result<AvailabilityReport> {
    audit_selected(config, prior, concurrency, Selection::Availability).await
}

/// Check only pure root value helpers, without repeating unresolved item probes.
///
/// # Errors
///
/// Returns configuration, startup, connection and worker failures. Checked
/// scalar mismatches and endpoint failures remain in the incremental report.
pub async fn audit_root_values_schema(
    config: &ScenarioConfig,
    prior: &SchemaAuditReport,
    concurrency: NonZeroUsize,
) -> Result<AvailabilityReport> {
    audit_selected(config, prior, concurrency, Selection::RootValues).await
}

/// Check missing finite command paths using invalid operands on a fresh owned guest.
///
/// Only explicit unsupported-command responses resolve work. A successful call
/// or an argument trap stays unresolved and never establishes mutation evidence.
/// Streams and lifecycle actions are excluded before the guest starts.
///
/// # Errors
///
/// Returns configuration, startup, connection, and worker-join failures.
pub async fn audit_missing_commands_schema(
    config: &ScenarioConfig,
    prior: &SchemaAuditReport,
    concurrency: NonZeroUsize,
) -> Result<AvailabilityReport> {
    audit_selected(config, prior, concurrency, Selection::MissingCommands).await
}

/// Resolve missing command paths only through explicit fresh parent-directory absence.
///
/// Only finite parent prints run. Streams and lifecycle leaf actions are never
/// invoked; a successful parent or an unspecified unsupported print stays open.
///
/// # Errors
///
/// Returns configuration, startup, connection, and worker-join failures.
pub async fn audit_missing_directories_schema(
    config: &ScenarioConfig,
    prior: &SchemaAuditReport,
    concurrency: NonZeroUsize,
) -> Result<AvailabilityReport> {
    audit_selected(config, prior, concurrency, Selection::MissingDirectories).await
}

/// Check locally discovered finite command availability on a fresh owned guest.
///
/// Invalid operands only establish explicit command absence. Accepted calls and
/// argument traps remain unresolved; they never establish configuration coverage.
///
/// # Errors
///
/// Returns configuration, startup, connection and worker failures. Individual
/// endpoint failures remain in the incremental report.
pub async fn audit_finite_commands_schema(
    config: &ScenarioConfig,
    prior: &SchemaAuditReport,
    concurrency: NonZeroUsize,
) -> Result<AvailabilityReport> {
    audit_selected(config, prior, concurrency, Selection::FiniteCommands).await
}

/// Check advertised unset commands whose property grammar has no legal alternatives.
///
/// A negative contract requires exact typed metadata, the exact property
/// rejection, and identical owned state before and afterward. Collections must
/// be empty, except the populated next-hop table whose rows strictly decode
/// without ignored fields. Nonempty grammars and other populated tables remain
/// fixture work. Each version supplies its own fresh evidence.
///
/// # Errors
///
/// Returns configuration, startup, connection, and worker failures. Individual
/// failed prerequisites and unexpected outcomes remain in the report.
pub async fn audit_empty_unset_schema(
    config: &ScenarioConfig,
    prior: &SchemaAuditReport,
    concurrency: NonZeroUsize,
) -> Result<AvailabilityReport> {
    audit_selected(config, prior, concurrency, Selection::EmptyUnset).await
}

/// Check advertised getters on fresh empty tables, with an invalid-property control.
///
/// This covers empty-table behavior only. It never credits returned property
/// values, successful populated decoding, or configuration mutations.
///
/// # Errors
///
/// Returns configuration, startup, connection, and worker-join failures.
/// Individual contract failures remain in the report.
pub async fn audit_empty_get_schema(
    config: &ScenarioConfig,
    prior: &SchemaAuditReport,
    concurrency: NonZeroUsize,
) -> Result<AvailabilityReport> {
    audit_selected(config, prior, concurrency, Selection::EmptyGet).await
}

/// Reuse ownership checks and worker bounds for both candidate selection strategies.
async fn audit_selected(
    config: &ScenarioConfig,
    prior: &SchemaAuditReport,
    concurrency: NonZeroUsize,
    selection: Selection,
) -> Result<AvailabilityReport> {
    validate_configuration(config, concurrency)?;
    let version = config.devices[0].version.as_str();
    let pending = match selection {
        Selection::MissingCommands => plans::select_missing(version, prior),
        Selection::MissingDirectories => directories::select(version, prior),
        Selection::FiniteCommands => plans::select_finite(version, prior),
        Selection::EmptyUnset => plans::select_empty_unset(version, prior),
        Selection::EmptyGet => plans::select_empty_get(version, prior),
        Selection::Availability | Selection::RootValues => plans::select(version, prior)
            .into_iter()
            .filter(|(_, kind)| !matches!(selection, Selection::RootValues) || *kind == ProbeKind::RootValue)
            .collect(),
    };
    let mut result = AvailabilityReport {
        report: SchemaAuditReport::default(),
        statistics: AvailabilityStatistics {
            router_os_version: version.into(),
            ..AvailabilityStatistics::default()
        },
    };
    if pending.is_empty() {
        return Ok(result);
    }
    let started = Instant::now();
    let mut owned_config = config.clone();
    let serial_getters = matches!(selection, Selection::EmptyGet) && version.starts_with("6.");
    owned_config.devices[0].serial_console |= serial_getters;
    let scenario = Box::pin(Scenario::spawn(&owned_config)).await?;
    let guest = scenario
        .device(&config.devices[0].name)
        .ok_or_else(|| Error::Io(io::Error::other("owned availability guest missing")))?;
    let seed = guest.client().await?;
    prerequisites::prepare(&seed, version, &pending, &config.devices[0].name, &mut result).await;
    let serial_properties = Arc::new(if serial_getters {
        let socket = guest
            .serial_socket()
            .ok_or_else(|| Error::Io(io::Error::other("owned getter console missing")))?;
        empty_get_serial::inspect(&seed, socket.to_path_buf(), &pending).await?
    } else {
        empty_get_serial::GetterGrammars::new()
    });
    let mut buckets: Vec<VecDeque<_>> = (0..concurrency.get()).map(|_| VecDeque::new()).collect();
    for (index, plan) in pending.into_iter().enumerate() {
        buckets[index % concurrency].push_back(plan);
    }
    let mut workers = JoinSet::new();
    for mut bucket in buckets {
        if bucket.is_empty() {
            continue;
        }
        let builder = seed
            .config()
            .clone()
            .with_connect_retry_timeout(DEADLINE)
            .with_connect_attempt_timeout(Duration::from_secs(3));
        let serial_properties = Arc::clone(&serial_properties);
        workers.spawn(async move { worker(builder, version, &mut bucket, &serial_properties).await });
    }

    let mut commands = Vec::new();
    while let Some(worker) = workers.join_next().await {
        let (entries, failures, calls, evidence, error) = worker.map_err(|error| Error::Io(io::Error::other(error)))?;
        result.statistics.failed += failures;
        result.statistics.probes += calls;
        result.report.merge(evidence);
        commands.extend(entries);
        if let Some(message) = error {
            result.report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.into(),
                router: config.devices[0].name.clone(),
                message,
            });
        }
    }
    if matches!(selection, Selection::MissingDirectories) {
        directories::expand(version, prior, &mut commands);
    }
    commands.sort_by(|left, right| left.command.cmp(&right.command));
    for entry in &commands {
        match entry.exercise {
            CommandExercise::Unavailable(_) => result.statistics.unavailable += 1,
            CommandExercise::Read { rows: 0 } => result.statistics.empty_reads += 1,
            CommandExercise::CheckedRejection { assertions } if assertions > 0 => {
                result.statistics.checked_rejections += 1;
            }
            _ => {}
        }
    }
    result.statistics.elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    result.report.inventories.push(CommandInventory {
        router: config.devices[0].name.clone(),
        router_os_version: version.into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands,
    });
    Ok(result)
}

/// A worker replaces only failed transport sessions; metadata values remain private.
async fn worker(
    builder: ClientBuilder,
    version: &str,
    bucket: &mut VecDeque<(CommandCoverage, ProbeKind)>,
    serial_properties: &empty_get_serial::GetterGrammars,
) -> (Vec<CommandCoverage>, usize, usize, SchemaAuditReport, Option<String>) {
    let mut entries = Vec::new();
    let mut failures = 0;
    let mut calls = 0;
    let mut report = SchemaAuditReport::default();
    let mut client = match Client::connect(builder.clone()).await {
        Ok(client) => client,
        Err(error) => return (entries, failures, calls, report, Some(error.to_string())),
    };
    while let Some((mut entry, kind)) = bucket.pop_front() {
        if entries.len() % 10 == 0 {
            info!(router_os_version = version, completed = entries.len(), next_command = %entry.command, "finite availability progress");
        }
        let root_command = if kind == ProbeKind::RootValue {
            root_traps::command(&entry.command)
        } else {
            None
        };
        let outcome = if kind == ProbeKind::EmptyUnset {
            empty_unset::probe(&client, version, &mut entry, &mut report, &mut calls).await
        } else if kind == ProbeKind::EmptyGet {
            let properties = serial_properties.get(&entry.command);
            empty_get::probe(&client, version, &mut entry, &mut report, &mut calls, properties).await
        } else if let Some(command) = root_command {
            root_traps::probe(&client, &mut entry, command, &mut calls).await
        } else {
            calls += 1;
            probe(&client, &mut entry, kind).await
        };
        if outcome != ProbeOutcome::Completed {
            tracing::warn!(router_os_version = version, command = %entry.command, outcome = ?outcome,
                "getter or availability probe failed; retaining endpoint evidence");
        }
        failures += usize::from(outcome != ProbeOutcome::Completed);
        entries.push(entry);
        if outcome == ProbeOutcome::SessionFailure {
            match Client::connect(builder.clone()).await {
                Ok(replacement) => client = replacement,
                Err(error) => return (entries, failures, calls, report, Some(error.to_string())),
            }
        }
    }
    (entries, failures, calls, report, None)
}

/// Candidate operands are safe only on a fresh, isolated, explicitly owned guest.
fn validate_configuration(config: &ScenarioConfig, concurrency: NonZeroUsize) -> Result<()> {
    if config.devices.len() != 1
        || !config.links.is_empty()
        || !config.devices[0].bootstrap.is_empty()
        || concurrency.get() > 8
    {
        return Err(Error::Io(io::Error::other(
            "availability requires one fresh guest, no bootstrap or links, and 1..=8 sessions",
        )));
    }
    Ok(())
}

/// Only explicit command absence or a completed finite empty read closes work.
async fn probe(client: &Client, entry: &mut CommandCoverage, kind: ProbeKind) -> ProbeOutcome {
    if kind == ProbeKind::RootValue {
        return probe_root_value(client, entry).await;
    }
    let attributes = match kind {
        ProbeKind::Print | ProbeKind::RootValue | ProbeKind::EmptyUnset | ProbeKind::EmptyGet => Vec::new(),
        ProbeKind::Get => vec![
            ("number", Some(ABSENT_ID)),
            ("value-name", Some("__audit_absent_property__")),
        ],
        ProbeKind::Item => vec![("numbers", Some(ABSENT_ID))],
        ProbeKind::MissingCommand => missing_operands(entry),
    };
    match timeout(DEADLINE, client.call_with_completion(&entry.command, &attributes)).await {
        Ok(Ok(raw)) if kind == ProbeKind::Print && raw.rows.is_empty() => {
            entry.exercise = CommandExercise::Read { rows: 0 };
            entry.assertions += 1;
            ProbeOutcome::Completed
        }
        Ok(Ok(raw)) => {
            // A populated untyped read is still a decoding/fixture task. Values
            // stay private; field names identify the missing model work.
            entry
                .observed_fields
                .extend(raw.rows.iter().flat_map(|row| row.keys().cloned()));
            ProbeOutcome::Completed
        }
        Ok(Err(error)) => {
            let failure = failure(&entry.command, &error);
            apply_failure(entry, failure)
        }
        Err(_) => {
            entry.exercise = CommandExercise::Failed(CommandFailure {
                command: entry.command.clone(),
                kind: CommandFailureKind::Timeout,
                message: "finite availability API deadline exceeded".into(),
            });
            ProbeOutcome::SessionFailure
        }
    }
}

/// Supply an invalid property and an absent selector without asserting either was accepted.
fn missing_operands(entry: &CommandCoverage) -> Vec<(&'static str, Option<&'static str>)> {
    let mut attributes = vec![("__audit_absent_property__", Some("invalid"))];
    if entry.arguments.contains("numbers") {
        attributes.push(("numbers", Some(ABSENT_ID)));
    } else if entry.command.ends_with("/get") {
        attributes.extend([
            ("number", Some(ABSENT_ID)),
            ("value-name", Some("__audit_absent_property__")),
        ]);
    }
    if entry.command.ends_with("/monitor") {
        attributes.push(("once", None));
    }
    attributes
}

/// Pure scripting helpers require a checked completion scalar, not a mutation.
async fn probe_root_value(client: &Client, entry: &mut CommandCoverage) -> ProbeOutcome {
    let Some(fixture) = root_value_fixture(&entry.command) else {
        return ProbeOutcome::InvalidResult;
    };
    match timeout(
        DEADLINE,
        client.call_with_completion(&entry.command, fixture.attributes),
    )
    .await
    {
        Ok(Ok(raw)) => apply_root_result(entry, &raw, fixture.expected),
        Ok(Err(error)) => apply_root_failure(entry, failure(&entry.command, &error)),
        Err(_) => {
            entry.exercise = CommandExercise::Failed(CommandFailure {
                command: entry.command.clone(),
                kind: CommandFailureKind::Timeout,
                message: "root value helper API deadline exceeded".into(),
            });
            ProbeOutcome::SessionFailure
        }
    }
}

/// A valid root fixture operand trap is a fresh failure, unlike an absent-item probe.
fn apply_root_failure(entry: &mut CommandCoverage, failed: CommandFailure) -> ProbeOutcome {
    if failed.kind == CommandFailureKind::Trap {
        entry.exercise = CommandExercise::Failed(failed);
        ProbeOutcome::InvalidResult
    } else {
        apply_failure(entry, failed)
    }
}

/// Keep a failed scalar contract distinct from a valid but unresolved item trap.
fn apply_root_result(entry: &mut CommandCoverage, raw: &RawCallResult, expected: Option<&str>) -> ProbeOutcome {
    let scalar = raw.completion.get("ret");
    if scalar.is_some_and(|value| expected.is_none_or(|expected| value == expected))
        || entry.command == "/nothing" && raw.rows.is_empty() && raw.completion.is_empty()
    {
        entry.exercise = CommandExercise::Read {
            rows: usize::from(scalar.is_some()),
        };
        entry.assertions += 1;
        ProbeOutcome::Completed
    } else {
        entry.exercise = CommandExercise::Failed(CommandFailure {
            command: entry.command.clone(),
            kind: if scalar.is_none() {
                CommandFailureKind::MissingScalar
            } else {
                CommandFailureKind::ValueMismatch
            },
            message: "pure root helper did not return its checked scalar result".into(),
        });
        ProbeOutcome::InvalidResult
    }
}

/// Argument/item traps prove neither absence nor a verified configuration effect.
fn apply_failure(entry: &mut CommandCoverage, failure: CommandFailure) -> ProbeOutcome {
    if failure.kind == CommandFailureKind::Unsupported {
        entry.exercise = CommandExercise::Unavailable(failure);
        ProbeOutcome::Completed
    } else if failure.kind != CommandFailureKind::Trap {
        entry.exercise = CommandExercise::Failed(failure);
        ProbeOutcome::SessionFailure
    } else {
        ProbeOutcome::Completed
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;

    use super::super::inventory::CommandOrigin;
    use super::super::inventory::empty_coverage;
    use super::*;

    #[test]
    fn root_argument_traps_remain_fresh_failures() {
        let mut entry = empty_coverage("/if".into(), CommandOrigin::Discovered);
        let failed = CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::Trap,
            message: "conditional is not boolean".into(),
        };
        assert_eq!(
            apply_root_failure(&mut entry, failed.clone()),
            ProbeOutcome::InvalidResult
        );
        assert_eq!(entry.exercise, CommandExercise::Failed(failed));
        assert_eq!(entry.assertions, 0);
    }

    #[test]
    fn root_scalar_mismatches_are_fresh_failures_without_reconnecting() {
        let mut entry = empty_coverage("/len".into(), CommandOrigin::Discovered);
        let mut raw = RawCallResult {
            rows: Vec::new(),
            completion: Row::new(),
        };
        assert_eq!(
            apply_root_result(&mut entry, &raw, Some("5")),
            ProbeOutcome::InvalidResult
        );
        assert!(matches!(
            entry.exercise,
            CommandExercise::Failed(CommandFailure {
                kind: CommandFailureKind::MissingScalar,
                ..
            })
        ));
        raw.completion.insert("ret".into(), "4".into());
        assert_eq!(
            apply_root_result(&mut entry, &raw, Some("5")),
            ProbeOutcome::InvalidResult
        );
        assert_eq!(entry.assertions, 0);
        raw.completion.insert("ret".into(), "5".into());
        assert_eq!(apply_root_result(&mut entry, &raw, Some("5")), ProbeOutcome::Completed);
        assert_eq!(entry.exercise, CommandExercise::Read { rows: 1 });
        assert_eq!(entry.assertions, 1);
        entry.command = "/nothing".into();
        raw.completion.clear();
        assert_eq!(apply_root_result(&mut entry, &raw, None), ProbeOutcome::Completed);
        assert_eq!(entry.exercise, CommandExercise::Read { rows: 0 });
    }

    #[test]
    fn absent_item_traps_do_not_turn_into_unsupported_commands() {
        let mut entry = empty_coverage("/queue/simple/remove".into(), CommandOrigin::Candidate);
        for message in ["no such item (4)", "input does not match any value of value-name"] {
            let failure = CommandFailure {
                command: entry.command.clone(),
                kind: CommandFailureKind::Trap,
                message: message.into(),
            };
            assert_eq!(apply_failure(&mut entry, failure), ProbeOutcome::Completed);
            assert!(matches!(entry.exercise, CommandExercise::NeedsFixture(_)));
            assert_eq!(entry.assertions, 0);
        }
        let failure = CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::Unsupported,
            message: "no such command".into(),
        };
        assert_eq!(apply_failure(&mut entry, failure), ProbeOutcome::Completed);
        assert!(matches!(entry.exercise, CommandExercise::Unavailable(_)));
    }

    #[test]
    fn historical_failures_are_preserved_without_counting_as_new_transport_failures() {
        let mut entry = empty_coverage("/routing/bgp/advertisements/get".into(), CommandOrigin::Candidate);
        let previous = CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::MissingScalar,
            message: "previous scalar fixture returned no value".into(),
        };
        entry.exercise = CommandExercise::Failed(previous.clone());
        let trap = CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::Trap,
            message: "no such item (4)".into(),
        };
        assert_eq!(apply_failure(&mut entry, trap), ProbeOutcome::Completed);
        assert_eq!(entry.exercise, CommandExercise::Failed(previous));
        assert_eq!(entry.assertions, 0);
    }

    #[test]
    fn transport_errors_remain_endpoint_local_failures() {
        let mut entry = empty_coverage("/queue/simple/print".into(), CommandOrigin::Candidate);
        let failure = CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::Transport,
            message: "connection closed".into(),
        };
        assert_eq!(apply_failure(&mut entry, failure), ProbeOutcome::SessionFailure);
        assert!(matches!(
            entry.exercise,
            CommandExercise::Failed(CommandFailure {
                kind: CommandFailureKind::Transport,
                ..
            })
        ));
    }
}

#[cfg(test)]
mod probe_tests;
