// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent system controls on freshly owned disposable guests.
mod backup;
mod license;
mod password;
mod ssh;
mod user_keys;
mod wireguard;

use core::str;
use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::Protocol;
use mikrotik_client::RawCallResult;
use mikrotik_common::row::BinaryRow;
use mikrotik_common::row::Row;
use mikrotik_crawler::builder_from_target;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::service::File;
use mikrotik_types::target::DeviceTarget;
use serde::de::DeserializeOwned;
use tokio::time::timeout;

use super::SchemaAuditReport;
use super::SchemaDecodeFailure;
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
use super::peers::record;
use crate::Error;
use crate::Result;

/// Bound commands separately from reboot recovery.
const DEADLINE: Duration = Duration::from_secs(10);

/// Verify password changes, owned backup restoration and free-license ID generation.
///
/// Requires one fresh isolated guest without bootstrap commands. Each contract
/// preserves its own native failures; guest ownership bounds all lifecycle effects.
///
/// # Errors
/// Returns invalid topology or startup failures. Native command, strict decoding,
/// state assertion and cleanup failures remain in the returned report.
pub async fn audit_system_control_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit(config, ControlScope::System).await
}

/// Verify host-key export, regeneration and import through the owned local binary API.
///
/// # Errors
/// Returns topology or startup failures. Native operations and cleanup failures
/// remain in the report; private exported key contents are never persisted.
pub async fn audit_ssh_host_key_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit(config, ControlScope::SshHostKeys).await
}

/// Verify backup persistence and restore without changing account credentials first.
///
/// # Errors
/// Returns topology or startup failures. Native saves, reboots, restores and
/// cleanup failures remain endpoint-local in the returned report.
pub async fn audit_backup_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit(config, ControlScope::Backup).await
}

/// Verify populated public and private user-key lifecycles on an owned fresh guest.
///
/// # Errors
/// Returns topology or startup failures. Native key imports, strict decoding,
/// association assertions and cleanup failures remain endpoint-local.
pub async fn audit_user_key_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit(config, ControlScope::UserKeys).await
}

/// Verify private `WireGuard` configuration import/export and complete cleanup.
///
/// # Errors
/// Returns topology or startup failures. Native exchange and strict state failures
/// remain endpoint-local; configuration bodies never enter response captures.
pub async fn audit_wireguard_exchange_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit(config, ControlScope::Wireguard).await
}

/// Keep rebooting controls separate from host-key state transitions.
enum ControlScope {
    /// Owned private configuration exchange without network traffic.
    Wireguard,
    /// Populated public/private user-key metadata and deletion.
    UserKeys,
    /// Isolate backup state from authentication or license side effects.
    Backup,
    /// Authentication, encrypted backup and license identity transitions.
    System,
    /// Private host-key material transitions without an SSH session.
    SshHostKeys,
}

/// Each scope uses exactly one fresh, exclusively owned disposable guest.
async fn audit(config: &ScenarioConfig, scope: ControlScope) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() || !config.devices[0].bootstrap.is_empty() {
        return Err(Error::Io(io::Error::other(
            "system controls require one fresh owned guest",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| mismatch("system controls", "owned guest missing"))?;
    let mut context = Context {
        client: guest.client().await?,
        target: guest.target().clone(),
        version: device.version.as_str(),
        report: SchemaAuditReport::default(),
        commands: Vec::new(),
    };
    match scope {
        ControlScope::Wireguard => {
            if let Err(error) = wireguard::exercise(&mut context).await {
                context.retain("/interface/wireguard/wg-import", &error);
            }
        }
        ControlScope::UserKeys => {
            if let Err(error) = user_keys::exercise(&mut context).await {
                context.retain("/user/ssh-keys/import", &error);
            }
        }
        ControlScope::Backup => {
            if let Err(error) = backup::exercise(&mut context).await {
                context.retain("/system/backup/load", &error);
            }
        }
        ControlScope::System => {
            if let Err(error) = password::exercise(&mut context).await {
                context.retain("/password", &error);
            }
            if let Err(error) = backup::exercise(&mut context).await {
                context.retain("/system/backup/load", &error);
            }
            if let Err(error) = license::exercise(&mut context).await {
                context.retain("/system/license/generate-new-id", &error);
            }
        }
        ControlScope::SshHostKeys => {
            if let Err(error) = ssh::exercise(&mut context).await {
                context.retain("/ip/ssh/import-host-key", &error);
            }
        }
    }
    context.report.inventories.push(CommandInventory {
        router: device.name.clone(),
        router_os_version: context.version.into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: context.commands,
    });
    Ok(context.report)
}

/// Actual target and typed observations remain local to the owned guest.
struct Context<'a> {
    /// Authenticated session replaced after an owned reboot.
    client: Client,
    /// Original credentials and loopback address of the owned guest.
    target: DeviceTarget,
    /// Exact catalog release supplying this evidence.
    version: &'a str,
    /// Strict shapes and command-local failures without private values.
    report: SchemaAuditReport,
    /// Asserted mutations and retained failures for this scope.
    commands: Vec<CommandCoverage>,
}

impl Context<'_> {
    /// Record strictly decoded native shapes before interpreting their meaning.
    async fn read<T: DeserializeOwned>(&mut self, command: &str) -> Result<Vec<T>> {
        let raw = call(&self.client, command, &[]).await?.rows;
        record::<T>(&mut self.report, self.version, command, &raw)
    }

    /// Decode native file bytes first; only metadata enters sanitized replay captures.
    async fn files(&mut self) -> Result<Vec<File>> {
        let command = "/file/print";
        let raw = timeout(DEADLINE, self.client.call_binary(command, &[]))
            .await
            .map_err(|_| Error::CommandTimeout {
                command: command.into(),
                duration: DEADLINE,
            })??;
        let typed = Client::decode_binary_rows::<File>(command, &raw.rows)?;
        let metadata = file_metadata(&raw.rows)?;
        record::<File>(&mut self.report, self.version, command, &metadata)?;
        Ok(typed)
    }

    /// Positive mutation evidence requires concrete assertions supplied by its contract.
    fn verified(&mut self, command: &str, assertions: usize, arguments: &[&str]) {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.assertions = assertions;
        entry.exercise = CommandExercise::ProbedMutation { assertions };
        entry
            .verified_arguments
            .extend(arguments.iter().map(|argument| (*argument).into()));
        self.commands.push(entry);
    }

    /// Preserve the failing endpoint and distinguish explicit absence from argument traps.
    fn retain(&mut self, fallback: &str, error: &Error) {
        let native = match error {
            Error::Client(client @ ClientError::Decode(decode)) => {
                self.report.decode_failures.push(SchemaDecodeFailure {
                    router_os_version: self.version.into(),
                    command: decode.command().into(),
                    model: decode.model().into(),
                    row_index: decode.row_index(),
                    message: decode.message().into(),
                });
                failure(decode.command(), client)
            }
            Error::Client(error) => failure(error.command().unwrap_or(fallback), error),
            Error::CommandTimeout { command, .. } => CommandFailure {
                command: command.clone(),
                kind: CommandFailureKind::Timeout,
                message: error.to_string(),
            },
            Error::StateMismatch { command, .. } | Error::RequiredEndpointEmpty { command } => CommandFailure {
                command: command.clone(),
                kind: CommandFailureKind::ValueMismatch,
                message: error.to_string(),
            },
            _ => CommandFailure {
                command: fallback.into(),
                kind: CommandFailureKind::Transport,
                message: error.to_string(),
            },
        };
        let mut entry = empty_coverage(native.command.clone(), CommandOrigin::Fixture);
        if native.kind == CommandFailureKind::Unsupported && native.command == fallback {
            entry.exercise = CommandExercise::Unavailable(native);
        } else {
            entry.exercise = CommandExercise::Failed(native);
            self.report.target_failures.push(SchemaTargetFailure {
                router_os_version: self.version.into(),
                router: "owned-system-controls".into(),
                message: error.to_string(),
            });
        }
        self.commands.retain(|prior| prior.command != entry.command);
        self.commands.push(entry);
    }
}

/// Bound every API operation and preserve its exact path on timeout.
async fn call(client: &Client, command: &str, attrs: &[(&str, Option<&str>)]) -> Result<RawCallResult> {
    timeout(DEADLINE, client.call_with_completion(command, attrs))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.into(),
            duration: DEADLINE,
        })?
        .map_err(Error::Client)
}

/// Prevent retry defaults from multiplying across failed owned controls.
async fn connect(target: &DeviceTarget) -> Result<Client> {
    Client::connect(builder_from_target(target, Protocol::Api, Duration::from_secs(3)))
        .await
        .map_err(Error::Client)
}

/// Failure explanations never contain returned values or private inputs.
fn mismatch(command: &str, message: &str) -> Error {
    Error::StateMismatch {
        command: command.into(),
        message: message.into(),
    }
}

/// File bodies remain byte-preserving in memory; persisted observations contain only metadata.
fn file_metadata(rows: &[BinaryRow]) -> Result<Vec<Row>> {
    rows.iter()
        .map(|row| {
            row.attributes()
                .filter(|(field, _)| *field != "contents")
                .map(|(field, value)| {
                    let text = value
                        .and_then(|bytes| str::from_utf8(bytes).ok())
                        .ok_or_else(|| mismatch("/file/print", "file metadata is not a text attribute"))?;
                    Ok((field.to_owned(), text.to_owned()))
                })
                .collect::<Result<Row>>()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_file_bytes_decode_without_entering_metadata() {
        let rows = [BinaryRow::from_attributes([
            (".id".into(), Some(b"*1".to_vec())),
            ("name".into(), Some(b"audit-owned.backup".to_vec())),
            ("contents".into(), Some(vec![0, 255, 1])),
            ("size".into(), Some(b"3".to_vec())),
        ])];
        let typed = Client::decode_binary_rows::<File>("/file/print", &rows).unwrap();
        assert_eq!(typed[0].contents.as_ref().unwrap().expose_secret(), &[0, 255, 1]);
        let metadata = file_metadata(&rows).unwrap();
        assert_eq!(metadata[0]["name"], "audit-owned.backup");
        assert!(!metadata[0].contains_key("contents"));
        assert_eq!(
            Client::decode_rows::<File>("/file/print", &metadata).unwrap()[0].size,
            typed[0].size
        );
        assert!(
            Client::decode_rows::<File>("/file/print", &metadata).unwrap()[0]
                .contents
                .is_none()
        );
    }
}
