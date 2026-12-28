// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disconnect owned sessions and require actual removal and reconnection.

use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_types::api::interface::PppoeClientInterface;
use mikrotik_types::api::interface::PppoeServerInterface;
use mikrotik_types::api::service::PppActive;
use tokio::time::sleep;
use tokio::time::timeout;

use super::CLIENT;
use super::USER;
use super::call;
use super::readback;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Removal and automatic redial remain bounded even if negotiation fails.
const CONVERGENCE: Duration = Duration::from_secs(60);

/// Require changed session identity after removal, then an empty session after disable.
pub(super) async fn exercise(
    client: &Client,
    server: &Client,
    version: &str,
    session: PppActive,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    let command = "/ppp/active/remove";
    let id = session.id.as_ref().ok_or_else(|| mismatch(command))?;
    call(server, command, &[("numbers", Some(id.as_str()))]).await?;
    let replacement = readback::collect(client, server, version, report, commands).await?;
    if replacement.id == session.id || replacement.session_id == session.session_id {
        return Err(mismatch(command));
    }
    commands[1].push(evidence::<PppActive>(
        command,
        &[],
        CommandExercise::ProbedMutation { assertions: 3 },
        3,
    ));

    let command = "/interface/pppoe-client/disable";
    call(client, command, &[("numbers", Some(CLIENT))]).await?;
    disconnected(client, server, version, report).await?;
    commands[0].push(evidence::<PppoeClientInterface>(
        command,
        &[],
        CommandExercise::ProbedMutation { assertions: 4 },
        4,
    ));
    let command = "/interface/pppoe-client/enable";
    call(client, command, &[("numbers", Some(CLIENT))]).await?;
    let restored = readback::collect(client, server, version, report, commands).await?;
    if restored.session_id == replacement.session_id {
        return Err(mismatch(command));
    }
    commands[0].push(evidence::<PppoeClientInterface>(
        command,
        &[],
        CommandExercise::ProbedMutation { assertions: 3 },
        3,
    ));
    Ok(())
}

/// Check both ends, including disappearance of the dynamically created interface.
pub(super) async fn disconnected(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
) -> Result<()> {
    timeout(CONVERGENCE, async {
        loop {
            let path = "/interface/pppoe-client/print";
            let raw = call(client, path, &[]).await?;
            let disabled = record::<PppoeClientInterface>(report, version, path, &raw)?
                .iter()
                .any(|row| {
                    row.name.as_ref().is_some_and(|name| name.as_str() == CLIENT)
                        && row.disabled == Some(true)
                        && row.running == Some(false)
                });
            let path = "/ppp/active/print";
            let raw = call(server, path, &[]).await?;
            let sessions = record::<PppActive>(report, version, path, &raw)?;
            let path = "/interface/pppoe-server/print";
            let raw = call(server, path, &[]).await?;
            let interfaces = record::<PppoeServerInterface>(report, version, path, &raw)?;
            if disabled
                && sessions.iter().all(|row| row.name.as_deref() != Some(USER))
                && interfaces.iter().all(|row| row.user.as_deref() != Some(USER))
            {
                return Ok(());
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .map_err(|_| mismatch("/interface/pppoe-client/disable"))?
}

/// Preserve command context without exposing peer values or credentials.
fn mismatch(command: &str) -> Error {
    Error::Io(io::Error::other(format!(
        "{command}: owned PPPoE state transition failed"
    )))
}
