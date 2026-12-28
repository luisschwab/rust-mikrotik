// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify BGP refresh/resend and stopped-session recovery on owned peers.

use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_types::RouterOsId;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::BgpSession;
use tokio::time::sleep;
use tokio::time::timeout;

use super::INSTANCE;
use super::call;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::record;
use crate::schema_audit::peers::single_mutation as mutation;

/// Bound control-plane processing without detached background tasks.
const DEADLINE: Duration = Duration::from_secs(30);

/// Readable protocol counters and state for the exact owned peer.
struct Snapshot {
    /// Runtime identifier selected from the typed owned instance.
    id: RouterOsId,
    /// Whether this peer has a live connection.
    established: bool,
    /// Native stopped state is independent of transient establishment flags.
    stopped: bool,
    /// Sent updates on v6, or all sent protocol messages on v7.
    sent: Option<u64>,
    /// Received updates on v6, or all received protocol messages on v7.
    received: Option<u64>,
}

/// Require an observable protocol effect for each accepted control command.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let v6 = version.starts_with('6');
    let actions = if v6 {
        &["refresh", "resend", "refresh-all", "resend-all"][..]
    } else {
        &["refresh", "resend"][..]
    };
    for action in actions {
        let before = snapshot(client, version, report).await?;
        let previous = if action.starts_with("refresh") {
            before.received
        } else {
            before.sent
        }
        .ok_or_else(|| {
            missing(if v6 {
                "/routing/bgp/peer/print"
            } else {
                "/routing/bgp/session/print"
            })
        })?;
        let number = before.id.to_string();
        let menu = if v6 {
            "/routing/bgp/peer"
        } else {
            "/routing/bgp/session"
        };
        let command = format!("{menu}/{action}");
        let all = action.ends_with("-all");
        let mut attributes = Vec::new();
        if !all {
            attributes.push(("numbers", Some(number.as_str())));
        }
        if !v6 || all {
            attributes.push(("afi", Some("ip")));
        }
        call(client, &command, &attributes).await?;
        timeout(DEADLINE, async {
            loop {
                let after = snapshot(client, version, report).await?;
                let current = if action.starts_with("refresh") {
                    after.received
                } else {
                    after.sent
                };
                let changed = current.is_some_and(|count| count > previous) && after.id == before.id;
                if changed && after.established {
                    break Result::Ok(());
                }
                sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.clone(),
            duration: DEADLINE,
        })??;
        let mut entry = mutation(&command);
        entry
            .verified_arguments
            .extend(attributes.iter().map(|(name, _)| (*name).to_owned()));
        commands.push(entry);
    }
    if !v6 {
        stop_and_clear(client, version, report, commands).await?;
    }
    Ok(())
}

/// Read exact typed session counters; missing counters do not imply success.
async fn snapshot(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<Snapshot> {
    if version.starts_with('6') {
        let command = "/routing/bgp/peer/print";
        let raw = call(client, command, &[]).await?;
        let rows = record::<BgpPeer>(report, version, command, &raw)?;
        let row = rows
            .into_iter()
            .find(|row| row.instance.as_deref() == Some(INSTANCE))
            .ok_or_else(|| missing(command))?;
        Ok(Snapshot {
            id: row.id.ok_or_else(|| missing(command))?,
            established: row.established == Some(true),
            stopped: false,
            sent: row.updates_sent,
            received: row.updates_received,
        })
    } else {
        let command = "/routing/bgp/session/print";
        let raw = call(client, command, &[]).await?;
        let rows = record::<BgpSession>(report, version, command, &raw)?;
        let row = rows
            .into_iter()
            .find(|row| row.instance.as_deref() == Some(INSTANCE))
            .ok_or_else(|| missing(command))?;
        Ok(Snapshot {
            id: row.id.ok_or_else(|| missing(command))?,
            established: row.established == Some(true),
            stopped: row.stopped == Some(true),
            sent: row.local_messages,
            received: row.remote_messages,
        })
    }
}

/// Stop the exact owned session, clear its stopped flag, and require reconnection.
async fn stop_and_clear(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let before = snapshot(client, version, report).await?;
    let number = before.id.to_string();
    let stop = "/routing/bgp/session/stop";
    call(client, stop, &[("numbers", Some(&number))]).await?;
    timeout(DEADLINE, async {
        loop {
            let after = snapshot(client, version, report).await?;
            if after.id == before.id && !after.established && after.stopped {
                break Result::Ok(());
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: stop.to_owned(),
        duration: DEADLINE,
    })??;
    let mut evidence = mutation(stop);
    evidence.assertions = 3;
    evidence.exercise = CommandExercise::ProbedMutation { assertions: 3 };
    evidence.verified_arguments.insert("numbers".to_owned());
    commands.push(evidence);
    let clear = "/routing/bgp/session/clear";
    call(client, clear, &[("numbers", Some(&number)), ("flag", Some("stopped"))]).await?;
    timeout(DEADLINE, async {
        loop {
            let after = snapshot(client, version, report).await?;
            if after.established && !after.stopped {
                break Result::Ok(());
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: clear.to_owned(),
        duration: DEADLINE,
    })??;
    super::readback::route(client, version, 0, report).await?;
    let mut evidence = mutation(clear);
    evidence
        .verified_arguments
        .extend(["numbers".to_owned(), "flag".to_owned()]);
    evidence.assertions = 3;
    evidence.exercise = CommandExercise::ProbedMutation { assertions: 3 };
    commands.push(evidence);
    Ok(())
}

/// Preserve the exact endpoint while omitting response values in postcondition failures.
fn missing(command: &str) -> Error {
    Error::Io(io::Error::other(format!(
        "{command}: owned instance, identifier, or protocol counters are missing"
    )))
}
