// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dedicated negative contracts for deliberate scripting returns and errors.

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_qemu_runner::Error;
use mikrotik_qemu_runner::audit::RootTrapCommand;
use mikrotik_qemu_runner::audit::audit_root_trap;

use super::ProbeOutcome;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::failure;

/// Only exact root paths have the captured literal-trap contract.
pub(super) fn command(path: &str) -> Option<RootTrapCommand> {
    match path {
        "/return" => Some(RootTrapCommand::Return),
        "/error" => Some(RootTrapCommand::Error),
        _ => None,
    }
}

/// Match both payloads and unchanged typed identity/environment before crediting a rejection.
pub(super) async fn probe(
    client: &Client,
    entry: &mut CommandCoverage,
    command: RootTrapCommand,
    calls: &mut usize,
) -> ProbeOutcome {
    match Box::pin(audit_root_trap(client, "owned-root-trap", command, calls)).await {
        Ok(()) => {
            entry.assertions += 6;
            entry.exercise = CommandExercise::CheckedRejection { assertions: 6 };
            entry.verified_arguments.insert(command.argument().into());
            ProbeOutcome::Completed
        }
        Err(Error::Client(error)) => {
            let session_failure = matches!(
                error,
                ClientError::Transport { .. }
                    | ClientError::Timeout { .. }
                    | ClientError::Connection { .. }
                    | ClientError::ConnectionClosed { .. }
                    | ClientError::Login(_)
            );
            entry.exercise = CommandExercise::Failed(failure(command.path(), &error));
            if session_failure {
                ProbeOutcome::SessionFailure
            } else {
                ProbeOutcome::InvalidResult
            }
        }
        Err(_) => {
            entry.exercise = CommandExercise::Failed(super::empty_unset::mismatch(
                command.path(),
                "literal root trap or unchanged typed state did not match",
            ));
            ProbeOutcome::InvalidResult
        }
    }
}
