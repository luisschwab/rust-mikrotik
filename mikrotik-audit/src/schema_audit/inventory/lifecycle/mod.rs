// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify lifecycle commands only on disposable guests owned by the CHR audit.

mod reset;

use core::result::Result as CoreResult;
use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::GuestProcessState;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_types::api::system::Resource;
use mikrotik_types::target::DeviceTarget;
use tokio::time::Instant;
use tokio::time::sleep;
use tokio::time::timeout;
use tracing::info;

use self::reset::ResetFixture;
use super::CommandExercise;
use super::CommandFailure;
use super::CommandFailureKind;
use super::CommandInventory;
use super::FixtureRequirement;
use super::PROBE_TIMEOUT;
use super::connect_probe_client;
use super::failure;

/// Restarting emulated v6 guests takes substantially longer than native v7 boot.
const RESTART_TIMEOUT: Duration = Duration::from_secs(120);
/// Avoid reconnecting continuously while the guest is restarting.
const RESTART_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// This bridge survives reboot and must disappear after configuration reset.
const MARKER: &str = "audit-lifecycle-marker";

/// Run lifecycle probes last, after typed reads and fixture mutations finish.
pub(in crate::schema_audit) async fn probe_lifecycle(guest: &mut MikrotikD, inventory: &mut CommandInventory) {
    let target = guest.target().clone();
    for command in ["/system/reboot", "/system/reset-configuration", "/system/shutdown"] {
        let Some(entry) = inventory.commands.iter_mut().find(|entry| entry.command == command) else {
            continue;
        };
        if !matches!(
            entry.exercise,
            CommandExercise::NeedsFixture(FixtureRequirement::Lifecycle)
        ) {
            continue;
        }
        info!(
            router = inventory.router,
            version = inventory.router_os_version,
            command,
            "checking owned guest lifecycle"
        );
        let result = if command == "/system/shutdown" {
            shutdown(guest, &target).await
        } else {
            restart(&target, command, &inventory.router_os_version).await
        };
        entry.exercise = match result {
            Ok(assertions) => {
                if command == "/system/reset-configuration" {
                    entry
                        .verified_arguments
                        .extend(["keep-users", "no-defaults", "skip-backup"].map(str::to_owned));
                }
                CommandExercise::ProbedMutation { assertions }
            }
            Err(error) if error.kind == CommandFailureKind::Unsupported && error.command == command => {
                CommandExercise::Unavailable(error)
            }
            Err(error) => {
                entry.exercise = CommandExercise::Failed(error);
                // Further lifecycle calls would obscure the guest state that failed.
                break;
            }
        };
    }
}

/// Preserve a marked configuration through reboot, then remove it through reset.
async fn restart(target: &DeviceTarget, command: &str, version: &str) -> CoreResult<usize, CommandFailure> {
    let client = connect_probe_client(target, PROBE_TIMEOUT)
        .await
        .map_err(|error| failure(command, &error))?;
    prepare_marker(&client, command).await?;
    let reset_fixture = if command == "/system/reset-configuration" {
        Some(ResetFixture::prepare(&client).await?)
    } else {
        None
    };
    let before_started = Instant::now();
    let before = resource(&client, command).await?;
    if !resource_version_matches(&before, version) {
        return Err(mismatch(
            command,
            "pre-restart resource version does not match the catalog fixture",
        ));
    }
    // CHR's default DHCP client provides the address used by QEMU forwarding.
    // Keep that default so a reset can be verified over the API after reboot.
    let attributes: &[(&str, Option<&str>)] = if command == "/system/reset-configuration" {
        &[
            ("keep-users", Some("yes")),
            ("no-defaults", Some("no")),
            ("skip-backup", Some("yes")),
        ]
    } else {
        &[]
    };
    info!(
        command,
        uptime_seconds = before.uptime.as_ref().map(|uptime| uptime.as_duration().as_secs()),
        "waiting for guest restart"
    );
    invoke_transition(&client, command, attributes).await?;
    drop(client);
    let deadline = Instant::now() + RESTART_TIMEOUT;
    let mut last_failure = None;
    while Instant::now() < deadline {
        match connect_probe_client(
            target,
            deadline.saturating_duration_since(Instant::now()).min(PROBE_TIMEOUT),
        )
        .await
        {
            Ok(client) => match resource(&client, command).await {
                Ok(after) if restarted_same_version(&before, &after, version, before_started.elapsed()) => {
                    let marker = marker_present(&client).await?;
                    if marker == (command == "/system/reboot") {
                        info!(
                            command,
                            uptime_seconds = after.uptime.as_ref().map(|uptime| uptime.as_duration().as_secs()),
                            "guest restart verified"
                        );
                        let flag_assertions = if let Some(fixture) = &reset_fixture {
                            fixture.verify(&client).await?
                        } else {
                            0
                        };
                        return Ok(3 + flag_assertions);
                    }
                    return Err(mismatch(
                        command,
                        "restart did not preserve or clear the marked configuration",
                    ));
                }
                Ok(after) => {
                    if !resource_version_matches(&after, version) {
                        return Err(mismatch(command, "guest returned with a different software version"));
                    }
                }
                Err(error) if matches!(error.kind, CommandFailureKind::Transport | CommandFailureKind::Timeout) => {
                    last_failure = Some(error);
                }
                Err(error) => return Err(error),
            },
            Err(error) => {
                let error = failure(command, &error);
                if !retryable_boot_failure(&error) {
                    return Err(error);
                }
                last_failure = Some(error);
            }
        }
        sleep(RESTART_POLL_INTERVAL).await;
    }
    if let Some(mut error) = last_failure {
        error.message = format!(
            "restart deadline expired; last {} failure: {}",
            error.command, error.message
        );
        return Err(error);
    }
    Err(CommandFailure {
        command: command.to_owned(),
        kind: CommandFailureKind::Timeout,
        message:
            "guest did not return with a verified uptime reset and the expected version within the restart deadline"
                .to_owned(),
    })
}

/// A shutdown earns evidence only when the owned QEMU child exits successfully.
async fn shutdown(guest: &mut MikrotikD, target: &DeviceTarget) -> CoreResult<usize, CommandFailure> {
    const COMMAND: &str = "/system/shutdown";
    let client = connect_probe_client(target, PROBE_TIMEOUT)
        .await
        .map_err(|error| failure(COMMAND, &error))?;
    resource(&client, COMMAND).await?;
    invoke_transition(&client, COMMAND, &[]).await?;
    drop(client);
    let deadline = Instant::now() + RESTART_TIMEOUT;
    while Instant::now() < deadline {
        match guest
            .process_state()
            .map_err(|error| mismatch(COMMAND, &error.to_string()))?
        {
            GuestProcessState::Exited(status) if status.success() => return Ok(1),
            GuestProcessState::Exited(_) | GuestProcessState::Stopped => {
                return Err(mismatch(
                    COMMAND,
                    "guest crashed or was stopped by the host instead of exiting cleanly",
                ));
            }
            GuestProcessState::Running => sleep(RESTART_POLL_INTERVAL).await,
        }
    }
    Err(CommandFailure {
        command: COMMAND.to_owned(),
        kind: CommandFailureKind::Timeout,
        message: "QEMU did not exit cleanly after the guest shutdown command".to_owned(),
    })
}

/// Disconnecting during a lifecycle call is acceptable only if its later state proves the transition.
async fn invoke_transition(
    client: &Client,
    command: &str,
    attributes: &[(&str, Option<&str>)],
) -> CoreResult<(), CommandFailure> {
    match bounded_call(client, command, attributes).await {
        Ok(_) => Ok(()),
        Err(error) if matches!(error.kind, CommandFailureKind::Transport | CommandFailureKind::Timeout) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Read the actual boot state through the strict resource model.
async fn resource(client: &Client, command: &str) -> CoreResult<Resource, CommandFailure> {
    match timeout(
        PROBE_TIMEOUT,
        client.call_typed::<Resource>("/system/resource/print", &[]),
    )
    .await
    {
        Ok(Ok(mut rows)) if rows.len() == 1 => Ok(rows.remove(0)),
        Ok(Ok(_)) => Err(mismatch(command, "resource read did not return exactly one row")),
        Ok(Err(error)) => Err(failure("/system/resource/print", &error)),
        Err(_) => Err(CommandFailure {
            command: "/system/resource/print".to_owned(),
            kind: CommandFailureKind::Timeout,
            message: "resource verification timed out".to_owned(),
        }),
    }
}

/// Seed and read back the marker before measuring either restart transition.
async fn prepare_marker(client: &Client, command: &str) -> CoreResult<(), CommandFailure> {
    // Use a fresh marker for each transition; ordinary audit removals ran earlier.
    let existing = marker_present(client).await?;
    if !existing {
        bounded_call(
            client,
            "/interface/bridge/add",
            &[("name", Some(MARKER)), ("disabled", Some("yes"))],
        )
        .await?;
    }
    if !marker_present(client).await? {
        return Err(mismatch(
            command,
            "marker bridge was absent immediately after its setup command",
        ));
    }
    Ok(())
}

/// Read only the marker's public name, without depending on unrelated bridge state.
async fn marker_present(client: &Client) -> CoreResult<bool, CommandFailure> {
    let rows = bounded_call(client, "/interface/bridge/print", &[(".proplist", Some("name"))]).await?;
    Ok(rows
        .iter()
        .any(|row| row.get("name").is_some_and(|name| name == MARKER)))
}

/// Bound each command independently and preserve its exact failure context.
async fn bounded_call(
    client: &Client,
    command: &str,
    attributes: &[(&str, Option<&str>)],
) -> CoreResult<Vec<Row>, CommandFailure> {
    match timeout(PROBE_TIMEOUT, client.call(command, attributes)).await {
        Ok(Ok(rows)) => Ok(rows),
        Ok(Err(error)) => Err(failure(command, &error)),
        Err(_) => Err(CommandFailure {
            command: command.to_owned(),
            kind: CommandFailureKind::Timeout,
            message: "lifecycle command or verification exceeded the probe deadline".to_owned(),
        }),
    }
}

/// During v6 reboot, login can return an authentication-shaped trap while the
/// shutdown is in progress. Retry that exact observed condition; real rejected
/// credentials remain fatal even during lifecycle verification.
fn retryable_boot_failure(error: &CommandFailure) -> bool {
    matches!(error.kind, CommandFailureKind::Transport | CommandFailureKind::Timeout)
        || (error.kind == CommandFailureKind::Authentication
            && error.message.contains("system is going to shutdown (6)"))
}

/// Compare the release token exactly while allowing the reported channel suffix.
fn resource_version_matches(resource: &Resource, expected: &str) -> bool {
    resource
        .version
        .as_ref()
        .is_some_and(|version| version.as_str().split_ascii_whitespace().next() == Some(expected))
}

/// Check for an uptime discontinuity relative to elapsed observer time.
/// A two-second margin accommodates whole-second wire timestamps.
fn restarted_same_version(before: &Resource, after: &Resource, expected: &str, elapsed: Duration) -> bool {
    resource_version_matches(before, expected)
        && resource_version_matches(after, expected)
        && before
            .uptime
            .as_ref()
            .zip(after.uptime.as_ref())
            .is_some_and(|(before, after)| {
                after.as_duration().saturating_add(Duration::from_secs(2))
                    < before.as_duration().saturating_add(elapsed)
            })
}

/// Report a failed transition postcondition without exposing response values.
fn mismatch(command: &str, message: &str) -> CommandFailure {
    CommandFailure {
        command: command.to_owned(),
        kind: CommandFailureKind::ValueMismatch,
        message: message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_types::Row;
    use mikrotik_types::deserialize;

    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn failed_marker_readback_blocks_reboot_and_rejected_transitions_remain_errors() {
        let print = "/interface/bridge/print";
        let reboot = "/system/reboot";
        let router = Router::start(vec![
            Exchange::reply(print, &[]),
            Exchange::reply("/interface/bridge/add", &[]),
            Exchange::reply(print, &[&["!re", "=name=unrelated"]]),
        ])
        .await;
        let failure = restart(&router.target, reboot, "7.24.5").await.unwrap_err();
        assert_eq!(failure.command, reboot);
        assert_eq!(failure.kind, CommandFailureKind::ValueMismatch);
        let requests = router.requests().await;
        assert_eq!(requests.len(), 3);
        assert!(requests[1].contains(&format!("=name={MARKER}")));
        let rejected = Router::start(vec![Exchange::reply(reboot, &[&["!trap", "=message=reboot refused"]])]).await;
        let failure = invoke_transition(&rejected.client().await, reboot, &[])
            .await
            .unwrap_err();
        assert_eq!(failure.command, reboot);
        assert_eq!(failure.kind, CommandFailureKind::Trap);
        assert_eq!(rejected.requests().await.len(), 1);
    }

    #[test]
    fn shutdown_login_trap_is_transient_but_rejected_credentials_are_not() {
        let mut error = CommandFailure {
            command: "/system/reboot".to_owned(),
            kind: CommandFailureKind::Authentication,
            message: "authentication failed: system is going to shutdown (6)".to_owned(),
        };
        assert!(retryable_boot_failure(&error));
        error.message = "authentication failed: invalid username or password".to_owned();
        assert!(!retryable_boot_failure(&error));
        error.kind = CommandFailureKind::Permission;
        assert!(!retryable_boot_failure(&error));
        error.kind = CommandFailureKind::Transport;
        assert!(retryable_boot_failure(&error));
    }

    #[test]
    fn restart_requires_uptime_reset_and_the_exact_catalog_release() {
        fn state(version: &str, uptime: &str) -> Resource {
            deserialize(&Row::from([
                ("version".to_owned(), version.to_owned()),
                ("uptime".to_owned(), uptime.to_owned()),
            ]))
            .unwrap()
        }
        let before = state("7.24.5 (stable)", "1m");
        assert!(restarted_same_version(
            &before,
            &state("7.24.5 (stable)", "2s"),
            "7.24.5",
            Duration::ZERO
        ));
        assert!(!restarted_same_version(
            &before,
            &state("7.24.5 (stable)", "1m"),
            "7.24.5",
            Duration::ZERO
        ));
        assert!(!restarted_same_version(
            &before,
            &state("7.24.50", "2s"),
            "7.24.5",
            Duration::ZERO
        ));
        assert!(!restarted_same_version(
            &before,
            &Resource::default(),
            "7.24.5",
            Duration::ZERO
        ));
        // A reboot starting soon after boot can return with a numerically larger uptime.
        let shortly_after_boot = state("7.24.5 (stable)", "2s");
        assert!(restarted_same_version(
            &shortly_after_boot,
            &state("7.24.5 (stable)", "5s"),
            "7.24.5",
            Duration::from_secs(20)
        ));
        // Whole-second uptime quantization must not produce a false restart.
        assert!(!restarted_same_version(
            &shortly_after_boot,
            &state("7.24.5 (stable)", "21s"),
            "7.24.5",
            Duration::from_secs(20)
        ));
        assert!(!restarted_same_version(
            &shortly_after_boot,
            &state("7.24.5 (stable)", "22s"),
            "7.24.5",
            Duration::from_secs(20)
        ));
    }
}
