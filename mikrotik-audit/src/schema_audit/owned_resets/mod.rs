// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned file and routing resets distinguish native no-ops from actual default restoration.
mod files;
mod routes;
mod vpls;

use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::RawCallResult;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use serde::de::DeserializeOwned;
use tokio::time::timeout;

use super::SchemaAuditReport;
use super::SchemaDecodeFailure;
use super::SchemaObservation;
use super::SchemaTargetFailure;
use super::inventory::CommandCoverage;
use super::inventory::CommandExercise;
use super::inventory::CommandFailure;
use super::inventory::CommandFailureKind;
use super::inventory::CommandInventory;
use super::inventory::CommandOrigin;
use super::inventory::DiscoveryStatus;
use super::inventory::empty_coverage;
use super::inventory::failure;
use super::model_fields::declared_fields;
use crate::Error;
use crate::Result;

/// Deadline for each finite API request and legacy file creation.
const DEADLINE: Duration = Duration::from_secs(10);

/// Exercise resets on newly owned files and private blackhole routes in one local CHR.
///
/// File contents and independent peer files must survive accepted no-op resets.
/// Routing resets must restore distance defaults and preserve an independent route.
/// Both contracts clean up their own objects and retain endpoint-local failures.
///
/// # Errors
/// Returns invalid configuration, startup, or initial connection errors. Contract
/// and cleanup failures remain in the returned report with their exact commands.
pub async fn audit_owned_reset_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit_selected(config, ResetScope::All).await
}

/// Exercise only VPLS reset overrides on one freshly owned local CHR.
///
/// # Errors
/// Returns invalid configuration, startup, or initial connection errors. Native
/// command, typed postcondition, and cleanup failures remain in the report.
pub async fn audit_owned_vpls_reset_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit_selected(config, ResetScope::Vpls).await
}

/// Select independent reset contracts without repeating unrelated cohorts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ResetScope {
    /// Every owned reset contract.
    All,
    /// Only the VPLS signaling override contract.
    Vpls,
}

/// Share fresh guest validation and lifetime across focused reset selections.
async fn audit_selected(config: &ScenarioConfig, scope: ResetScope) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() || !config.devices[0].bootstrap.is_empty() {
        return Err(mismatch(
            "owned resets",
            "one fresh isolated guest without bootstrap is required",
        ));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| mismatch("owned resets", "guest missing"))?;
    audit_guest_selected(guest, device.version.as_str(), &device.name, scope).await
}

/// Reuse the same native contracts inside the full owned software workflow.
pub(super) async fn audit_guest(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    audit_guest_selected(guest, version, router, ResetScope::All).await
}

/// Collect selected contracts on the existing owned connection and retain independent failures.
async fn audit_guest_selected(
    guest: &MikrotikD,
    version: &str,
    router: &str,
    scope: ResetScope,
) -> Result<SchemaAuditReport> {
    let client = guest.client().await?;
    let mut context = Context {
        client: &client,
        version,
        router,
        report: SchemaAuditReport::default(),
        commands: Vec::new(),
    };
    if scope == ResetScope::All {
        files::audit(&mut context).await;
        routes::audit(&mut context).await;
    }
    vpls::audit(&mut context).await;
    context.report.inventories.push(CommandInventory {
        router: router.into(),
        router_os_version: version.into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: context.commands,
    });
    Ok(context.report)
}

/// Shared guest connection and metadata-only evidence for the two independent contracts.
struct Context<'a> {
    /// Connection to the freshly owned guest.
    client: &'a Client,
    /// Exact catalog release under test.
    version: &'a str,
    /// Local fixture guest name.
    router: &'a str,
    /// Typed observations and endpoint-local failures.
    report: SchemaAuditReport,
    /// Only command outcomes with fresh local evidence.
    commands: Vec<CommandCoverage>,
}

impl Context<'_> {
    /// Preserve the exact native command and bound its response time.
    async fn call(&self, path: &str, attributes: &[(&str, Option<&str>)]) -> Result<RawCallResult> {
        timeout(DEADLINE, self.client.call_with_completion(path, attributes))
            .await
            .map_err(|_| Error::CommandTimeout {
                command: path.into(),
                duration: DEADLINE,
            })?
            .map_err(Error::Client)
    }

    /// Strictly decode a finite print and retain actual observed or unknown fields.
    async fn rows<T: DeserializeOwned>(&mut self, path: &str) -> Result<Vec<T>> {
        let audited = timeout(DEADLINE, self.client.call_audited::<T>(path, &[]))
            .await
            .map_err(|_| Error::CommandTimeout {
                command: path.into(),
                duration: DEADLINE,
            })?
            .map_err(|error| {
                if let ClientError::Decode(decode) = &error {
                    self.report.decode_failures.push(SchemaDecodeFailure {
                        router_os_version: self.version.into(),
                        command: decode.command().into(),
                        model: decode.model().into(),
                        row_index: decode.row_index(),
                        message: decode.message().into(),
                    });
                }
                Error::Client(error)
            })?;
        let ignored_fields = audited
            .row_fields()
            .iter()
            .flat_map(|row| row.ignored_fields().iter().cloned())
            .collect();
        self.report.observations.push(SchemaObservation {
            router_os_version: self.version.into(),
            command: path.into(),
            model: audited.model().into(),
            observed_fields: audited
                .row_fields()
                .iter()
                .flat_map(|row| row.observed_fields().iter().cloned())
                .collect(),
            ignored_fields,
            modeled_fields: declared_fields::<T>(),
        });
        if audited.row_fields().iter().any(|row| !row.ignored_fields().is_empty()) {
            return Err(mismatch(path, "strict typed print retained unknown fields"));
        }
        Ok(audited.into_rows())
    }

    /// Record a completed contract with its actual assertion count.
    fn passed(&mut self, path: &str, exercise: CommandExercise, assertions: usize) {
        let mut entry = empty_coverage(path.into(), CommandOrigin::Fixture);
        entry.exercise = exercise;
        entry.assertions = assertions;
        self.commands.push(entry);
    }

    /// Retain both the actual command failure and a failing report outcome.
    fn failed(&mut self, path: &str, error: &Error) {
        let command_failure = match error {
            Error::Client(ClientError::Decode(error)) => CommandFailure {
                command: error.command().into(),
                kind: CommandFailureKind::Decoding,
                message: error.to_string(),
            },
            Error::Client(error) => failure(error.command().unwrap_or(path), error),
            Error::CommandTimeout { command, .. } => CommandFailure {
                command: command.clone(),
                kind: CommandFailureKind::Timeout,
                message: error.to_string(),
            },
            _ => CommandFailure {
                command: path.into(),
                kind: CommandFailureKind::ValueMismatch,
                message: error.to_string(),
            },
        };
        self.report.target_failures.push(SchemaTargetFailure {
            router_os_version: self.version.into(),
            router: self.router.into(),
            message: error.to_string(),
        });
        let command = command_failure.command.clone();
        self.passed(&command, CommandExercise::Failed(command_failure), 0);
    }

    /// Credit only a fresh explicit native unsupported-command result.
    fn unavailable(&mut self, path: &str, error: &ClientError) {
        self.passed(path, CommandExercise::Unavailable(failure(path, error)), 0);
    }
}

/// Report a postcondition failure without exposing configuration values.
fn mismatch(path: &str, message: &str) -> Error {
    Error::Io(io::Error::other(format!("{path}: {message}")))
}

/// Successful resets have neither rows nor scalar completion values.
fn empty_response(path: &str, result: &RawCallResult) -> Result<()> {
    if result.rows.is_empty() && result.completion.is_empty() {
        Ok(())
    } else {
        Err(mismatch(path, "unexpected reset response"))
    }
}
