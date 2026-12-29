// SPDX-License-Identifier: MIT OR Apache-2.0

//! Expected scripting traps must retain their literal values and leave state unchanged.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::system::Identity;
use mikrotik_types::api::system::ScriptEnvironment;
use tokio::time::timeout;

use crate::Error;
use crate::MikrotikD;
use crate::Result;

/// Root scripting commands whose declared behavior is to terminate with a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootTrapCommand {
    /// `/return` reports its literal argument through a trap on the captured CHR heads.
    Return,
    /// `/error` deliberately raises its supplied message.
    Error,
}

impl RootTrapCommand {
    /// Exact binary API command path.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Return => "/return",
            Self::Error => "/error",
        }
    }

    /// Operand name from this command's CLI syntax.
    #[must_use]
    pub const fn argument(self) -> &'static str {
        match self {
            Self::Return => "value",
            Self::Error => "message",
        }
    }
}

/// Check both trap-producing root commands on an owned version-stress guest.
///
/// # Errors
/// Returns timeout, transport, decoding, unexpected trap, or state postcondition errors.
pub async fn audit_root_traps(guest: &MikrotikD) -> Result<()> {
    let client = guest.client().await?;
    let mut calls = 0;
    for command in [RootTrapCommand::Return, RootTrapCommand::Error] {
        audit_root_trap(&client, guest.name(), command, &mut calls).await?;
    }
    Ok(())
}

/// Verify two distinct literal traps, unchanged typed state, and connection reuse.
///
/// The caller must own the target guest. No command is executed from the supplied
/// marker strings. Markers are public fixture literals, and audit evidence omits them.
///
/// # Errors
/// Returns finite-call timeout, API, decoding, or postcondition errors.
pub async fn audit_root_trap(client: &Client, router: &str, command: RootTrapCommand, calls: &mut usize) -> Result<()> {
    let before = Box::pin(state(client, calls)).await?;
    for marker in [
        "audit-root-trap-first",
        "audit-root-trap-second",
        "no such command",
        "permission denied",
        "unknown command",
        "operation not permitted",
    ] {
        *calls += 1;
        let reply = timeout(
            Duration::from_secs(5),
            client.call(command.path(), &[(command.argument(), Some(marker))]),
        )
        .await
        .map_err(|_| {
            Error::Client(ClientError::Timeout {
                operation: command.path(),
                duration: Duration::from_secs(5),
            })
        })?;
        match reply {
            Err(error) if literal_trap_matches(&error, command, marker) => {}
            Err(error) => return Err(Error::Client(error)),
            Ok(_) => return Err(assertion(router, command, "expected literal scripting trap was absent")),
        }
        if Box::pin(state(client, calls)).await? != before {
            return Err(assertion(
                router,
                command,
                "root trap changed identity or scripting environment",
            ));
        }
    }
    Ok(())
}

/// Match the exact captured root endpoint, category omission, and caller-supplied literal.
fn literal_trap_matches(error: &ClientError, command: RootTrapCommand, marker: &str) -> bool {
    matches!(error, ClientError::Trap { command: path, category: None, message } if path == command.path() && message == marker)
}

/// Both typed state reads also prove that a pending trap completion cannot corrupt the next call.
async fn state(client: &Client, calls: &mut usize) -> Result<(Vec<Identity>, Vec<ScriptEnvironment>)> {
    timeout(Duration::from_secs(10), async {
        *calls += 1;
        let identity = client.call_typed("/system/identity/print", &[]).await?;
        *calls += 1;
        let environment = client.call_typed("/system/script/environment/print", &[]).await?;
        Ok((identity, environment))
    })
    .await
    .map_err(|_| {
        Error::Client(ClientError::Timeout {
            operation: "/system/script/environment/print",
            duration: Duration::from_secs(10),
        })
    })?
}

/// Preserve command context without retaining return or error payloads.
fn assertion(router: &str, command: RootTrapCommand, message: &str) -> Error {
    Error::Assertion {
        router: router.into(),
        command: command.path().into(),
        message: message.into(),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_root_traps_match_literal_contracts_without_hiding_other_failures() {
        let captures: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/chr-root-traps.json")).unwrap();
        for capture in captures.as_array().unwrap() {
            let command = match capture["command"].as_str().unwrap() {
                "/return" => RootTrapCommand::Return,
                "/error" => RootTrapCommand::Error,
                _ => panic!("unexpected root command"),
            };
            assert!(capture["rows"].as_array().unwrap().is_empty());
            assert!(capture["completion"].as_object().unwrap().is_empty());
            let traps = capture["traps"].as_array().unwrap();
            assert_eq!(traps.len(), 1);
            assert!(traps[0].get("category").is_none());
            let marker = traps[0]["message"].as_str().unwrap();
            let error = ClientError::Trap {
                command: command.path().into(),
                category: None,
                message: marker.into(),
            };
            assert!(literal_trap_matches(&error, command, marker));
            assert!(!literal_trap_matches(&error, command, "different marker"));
            let opposite = if command == RootTrapCommand::Return {
                RootTrapCommand::Error
            } else {
                RootTrapCommand::Return
            };
            assert!(!literal_trap_matches(&error, opposite, marker));
            let unsupported = ClientError::UnsupportedCommand {
                command: command.path().into(),
                message: marker.into(),
            };
            assert!(!literal_trap_matches(&unsupported, command, marker));
        }
    }
}
