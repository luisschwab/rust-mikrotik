// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded transport, typed observations, and endpoint-local evidence.

use mikrotik_client::Error as ClientError;
use mikrotik_client::RawCallResult;
use mikrotik_common::row::Row;
use tokio::time::timeout;

use super::CALL_TIMEOUT;
use super::Context;
use crate::Error;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;
use crate::schema_audit::menu_batch::MenuFamily;

impl Context<'_> {
    /// Apply only the wire dialect differences observed on this exact major version.
    pub(super) fn attributes(&self, index: usize) -> Vec<(&'static str, String)> {
        let mut attributes = self.family.attributes(index);
        if self.family == MenuFamily::DhcpLease && self.version.starts_with("6.") {
            // V6 prints queue placement only when the lease has a rate policy.
            attributes.push(("rate-limit", "64000/64000".into()));
        }
        if self.family == MenuFamily::Vpls && self.version.starts_with("6.") {
            for (field, _) in &mut attributes {
                if *field == "peer" {
                    *field = "remote-peer";
                }
            }
        }
        if self.family == MenuFamily::MplsTePath {
            for (field, value) in &mut attributes {
                if *field == "hops" {
                    *value = value.replace(":strict", "/strict");
                }
            }
        }
        if self.family == MenuFamily::OspfRange && self.version.starts_with("6.") {
            for (field, _) in &mut attributes {
                if *field == "prefix" {
                    *field = "range";
                }
            }
        }
        if !self.supports_disabled() {
            attributes.retain(|(field, _)| *field != "disabled");
        }
        if self.family == MenuFamily::SerialRemoteAccess && !self.legacy_serial_access() {
            for (field, value) in &mut attributes {
                if *field == "remote-addresses" {
                    value.push_str("@1234");
                }
            }
        }
        if self.family == MenuFamily::SerialRemoteAccess && self.legacy_serial_access() {
            for (field, _) in &mut attributes {
                *field = match *field {
                    "ip-port" => "tcp-port",
                    "remote-addresses" => "allowed-addresses",
                    other => other,
                };
            }
            attributes.push(("port", "serial0".into()));
        }
        attributes
    }

    /// Select ownership using this release's actual listening-port field.
    pub(super) fn selector(&self) -> &'static str {
        if self.family == MenuFamily::OspfRange && self.version.starts_with("6.") {
            "range"
        } else if self.family == MenuFamily::SerialRemoteAccess && self.legacy_serial_access() {
            "tcp-port"
        } else {
            self.family.selector()
        }
    }

    /// The expanded serial forwarding schema was introduced with v7.23.
    pub(super) fn legacy_serial_access(&self) -> bool {
        self.version.starts_with("6.")
            || self
                .version
                .split('.')
                .nth(1)
                .and_then(|minor| minor.parse::<u8>().ok())
                .is_some_and(|minor| minor < 23)
    }

    /// V6 RIP keys use activation dates rather than a disabled property.
    pub(super) fn supports_disabled(&self) -> bool {
        self.family.supports_disabled() && !(self.family == MenuFamily::RipKey && self.version.starts_with("6."))
    }

    /// Count and bound a single API request with exact command context.
    pub(super) async fn call(
        &mut self,
        operation: &str,
        attributes: &[(&str, String)],
    ) -> Result<RawCallResult, CommandFailure> {
        let path = format!("{}/{operation}", self.family.menu());
        self.call_path(&path, attributes).await
    }

    /// Bound dependency operations with their actual endpoint, retaining local errors.
    pub(super) async fn call_path(
        &mut self,
        path: &str,
        attributes: &[(&str, String)],
    ) -> Result<RawCallResult, CommandFailure> {
        self.calls += 1;
        let attributes: Vec<_> = attributes
            .iter()
            .map(|(key, value)| (*key, Some(value.as_str())))
            .collect();
        timeout(CALL_TIMEOUT, self.client.call_with_completion(path, &attributes))
            .await
            .map_err(|_| CommandFailure {
                command: path.into(),
                kind: CommandFailureKind::Timeout,
                message: "menu-batch API deadline exceeded".into(),
            })?
            .map_err(|error| failure(path, &error))
    }

    /// Strictly decode the menu and union observations across state transitions.
    pub(super) async fn read(&mut self) -> Result<Vec<Row>, CommandFailure> {
        let raw = self.call("print", &[]).await?.rows;
        let path = format!("{}/print", self.family.menu());
        self.model
            .record(&mut self.report, self.version, &path, &raw)
            .map_err(|error| CommandFailure {
                command: path.clone(),
                kind: CommandFailureKind::Decoding,
                message: match error {
                    Error::Client(ClientError::Decode(error)) => error.message().to_owned(),
                    other => other.to_string(),
                },
            })?;
        let entry = self.model.evidence(&path, &raw);
        if let Some(previous) = self.commands.get_mut(&path) {
            previous.observed_fields.extend(entry.observed_fields);
            previous.unobserved_model_fields = previous
                .modeled_fields
                .difference(&previous.observed_fields)
                .cloned()
                .collect();
            previous.assertions += 1;
            let prior_rows = match previous.exercise {
                CommandExercise::Read { rows } => rows,
                _ => 0,
            };
            previous.exercise = CommandExercise::Read {
                rows: prior_rows.max(raw.len()),
            };
        } else {
            self.commands.insert(path, entry);
        }
        Ok(raw)
    }

    /// Allocate command metadata without preserving response values.
    pub(super) fn entry(&mut self, operation: &str) -> &mut CommandCoverage {
        let path = format!("{}/{operation}", self.family.menu());
        self.commands
            .entry(path.clone())
            .or_insert_with(|| empty_coverage(path, CommandOrigin::Fixture))
    }

    /// Record verified changes only after their readback assertions pass.
    pub(super) fn mutation(
        &mut self,
        operation: &str,
        assertions: usize,
        arguments: impl IntoIterator<Item = impl Into<String>>,
    ) {
        let entry = self.entry(operation);
        entry.assertions += assertions;
        entry.verified_arguments.extend(arguments.into_iter().map(Into::into));
        entry.exercise = CommandExercise::ProbedMutation {
            assertions: entry.assertions,
        };
    }

    /// Preserve a local failure even if a later supporting call succeeds.
    pub(super) fn failed(&mut self, error: CommandFailure) {
        if error.kind != CommandFailureKind::Unsupported {
            tracing::warn!(router_os_version = self.version, command = %error.command, kind = ?error.kind,
                message = %error.message, "checked menu operation failed");
            self.failed_commands.insert(error.command.clone());
            self.report.target_failures.push(SchemaTargetFailure {
                router_os_version: self.version.into(),
                router: self.family.menu().into(),
                message: format!("{}: {}", error.command, error.message),
            });
        }
        let entry = self
            .commands
            .entry(error.command.clone())
            .or_insert_with(|| empty_coverage(error.command.clone(), CommandOrigin::Fixture));
        entry.exercise = if error.kind == CommandFailureKind::Unsupported {
            CommandExercise::Unavailable(error)
        } else {
            CommandExercise::Failed(error)
        };
    }

    /// Identify the command whose checked state was missing.
    pub(super) fn mismatch(&self, operation: &str, message: &str) -> CommandFailure {
        CommandFailure {
            command: format!("{}/{operation}", self.family.menu()),
            kind: CommandFailureKind::ValueMismatch,
            message: message.into(),
        }
    }
}
