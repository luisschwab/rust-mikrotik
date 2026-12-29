// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated force-renew must reach the exact owned client and reset its lease.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpServer;
use mikrotik_types::primitives::MacAddress;
use tokio::time::sleep;
use tokio::time::timeout;

use super::SERVER;
use super::argument;
use super::call;
use super::readback::bound;
use super::readback::lease;
use super::readback::missing;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;
use crate::schema_audit::peers::refresh;

/// A missing protocol transition remains a failure despite an accepted API call.
const DEADLINE: Duration = Duration::from_secs(30);
/// Server-initiated renewal command whose availability is probed on each release.
const COMMAND: &str = "/ip/dhcp-server/lease/send-reconfigure";

/// Configure and verify force-renew where this guest supports the protocol.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    mac: MacAddress,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    if let Some(lease_id) = configure(client, server, version, mac, report, commands).await? {
        exercise(client, server, version, mac, &lease_id, report, commands).await?;
    }
    Ok(())
}

/// Enable both sides and retain explicit per-version availability evidence.
async fn configure(
    client: &Client,
    server: &Client,
    version: &str,
    mac: MacAddress,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<Option<String>> {
    let (_, binding) = bound(client, version, report).await?;
    let client_id = binding.id.ok_or_else(|| missing("/ip/dhcp-client/print"))?.to_string();
    let raw = call(server, "/ip/dhcp-server/print", &[]).await?;
    let owned = record::<DhcpServer>(report, version, "/ip/dhcp-server/print", &raw)?
        .into_iter()
        .find(|row| row.name.as_deref() == Some(SERVER))
        .ok_or_else(|| missing("/ip/dhcp-server/print"))?;
    let server_id = owned.id.ok_or_else(|| missing("/ip/dhcp-server/print"))?.to_string();
    let (mut client_entry, client_supported) =
        enable(client, "/ip/dhcp-client/set", &client_id, "allow-reconfigure").await?;
    let (mut server_entry, server_supported) =
        enable(server, "/ip/dhcp-server/set", &server_id, "use-reconfigure").await?;
    let (_, reservation) = lease(server, version, mac, report).await?;
    let lease_id = reservation
        .id
        .ok_or_else(|| missing("/ip/dhcp-server/lease/print"))?
        .to_string();
    if !client_supported || !server_supported {
        commands[0].push(client_entry);
        commands[1].push(server_entry);
        let mut entry = empty_coverage(COMMAND.to_owned(), CommandOrigin::Fixture);
        match call(server, COMMAND, &[("numbers", Some(&lease_id))]).await {
            Err(Error::Client(ClientError::UnsupportedCommand { message, .. })) => {
                entry.exercise = CommandExercise::Unavailable(CommandFailure {
                    command: COMMAND.to_owned(),
                    kind: CommandFailureKind::Unsupported,
                    message,
                });
            }
            Err(error) => return Err(error),
            Ok(_) => return Err(missing(COMMAND)),
        }
        commands[1].push(entry);
        return Ok(None);
    }
    // The documented client option takes effect when its lease is renewed.
    call(client, "/ip/dhcp-client/renew", &[("numbers", Some(&client_id))]).await?;
    timeout(DEADLINE, async {
        loop {
            let (_, binding) = bound(client, version, report).await?;
            let (_, reservation) = lease(server, version, mac, report).await?;
            if binding.allow_reconfigure == Some(true)
                && binding.reconfigure_key.is_some()
                && binding.reconfigure_last_counter.is_some()
                && reservation.reconfigure_key.is_some()
                && reservation.reconfigure_last_sent.is_some()
            {
                break Result::Ok(());
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: "/ip/dhcp-client/renew".to_owned(),
        duration: DEADLINE,
    })??;
    let raw = call(server, "/ip/dhcp-server/print", &[]).await?;
    if !record::<DhcpServer>(report, version, "/ip/dhcp-server/print", &raw)?
        .iter()
        .any(|row| row.name.as_deref() == Some(SERVER) && row.use_reconfigure == Some(true))
    {
        return Err(missing("/ip/dhcp-server/set"));
    }
    refresh(
        &mut commands[1],
        evidence::<DhcpServer>(
            "/ip/dhcp-server/print",
            &raw,
            CommandExercise::Read { rows: raw.len() },
            1,
        ),
    );
    for entry in [&mut client_entry, &mut server_entry] {
        entry.assertions += 1;
        entry.exercise = CommandExercise::ProbedMutation {
            assertions: entry.assertions,
        };
        entry.verified_arguments.insert("numbers".to_owned());
    }
    client_entry.verified_arguments.insert("allow-reconfigure".to_owned());
    server_entry.verified_arguments.insert("use-reconfigure".to_owned());
    commands[0].push(client_entry);
    commands[1].push(server_entry);
    Ok(Some(lease_id))
}

/// Repeat the authenticated protocol transition against the same owned lease.
async fn exercise(
    client: &Client,
    server: &Client,
    version: &str,
    mac: MacAddress,
    lease_id: &str,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    // Repeat to establish monotonic counters rather than accepting a stale positive value.
    for _ in 0..2 {
        sleep(Duration::from_secs(2)).await;
        let (_, before_client) = bound(client, version, report).await?;
        let (_, before_lease) = lease(server, version, mac, report).await?;
        call(server, COMMAND, &[("numbers", Some(lease_id))]).await?;
        timeout(DEADLINE, async {
            loop {
                let (client_raw, after_client) = bound(client, version, report).await?;
                let (lease_raw, after_lease) = lease(server, version, mac, report).await?;
                if advanced(&before_client, &before_lease, &after_client, &after_lease) {
                    refresh(
                        &mut commands[0],
                        evidence::<DhcpClient>(
                            "/ip/dhcp-client/print",
                            &client_raw,
                            CommandExercise::Read { rows: client_raw.len() },
                            3,
                        ),
                    );
                    refresh(
                        &mut commands[1],
                        evidence::<DhcpLease>(
                            "/ip/dhcp-server/lease/print",
                            &lease_raw,
                            CommandExercise::Read { rows: lease_raw.len() },
                            2,
                        ),
                    );
                    break Result::Ok(());
                }
                sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| Error::CommandTimeout {
            command: COMMAND.to_owned(),
            duration: DEADLINE,
        })??;
    }
    let mut entry = empty_coverage(COMMAND.to_owned(), CommandOrigin::Fixture);
    entry.assertions = 10;
    entry.exercise = CommandExercise::ProbedMutation { assertions: 10 };
    entry.verified_arguments.insert("numbers".to_owned());
    commands[1].push(entry);
    Ok(())
}

/// Probe each enabling argument without interpreting a transport failure as absence.
async fn enable(client: &Client, command: &str, number: &str, argument: &str) -> Result<(CommandCoverage, bool)> {
    argument::probe(client, command, number, argument, "yes").await
}

/// Both sides must advance while retaining the owned IDs and leased address.
fn advanced(before: &DhcpClient, previous: &DhcpLease, after: &DhcpClient, current: &DhcpLease) -> bool {
    before.id.is_some()
        && before.id == after.id
        && previous.id.is_some()
        && previous.id == current.id
        && before.address.is_some()
        && before.address == after.address
        && after
            .address
            .as_ref()
            .is_some_and(|address| Some(address.address()) == current.active_address)
        && before
            .reconfigure_last_counter
            .zip(after.reconfigure_last_counter)
            .is_some_and(|(old, new)| new > old)
        && previous
            .reconfigure_last_sent
            .zip(current.reconfigure_last_sent)
            .is_some_and(|(old, new)| new > old)
        && before
            .expires_after
            .as_ref()
            .zip(after.expires_after.as_ref())
            .is_some_and(|(old, new)| new.as_duration() > old.as_duration())
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        phase: String,
        command: String,
        rows: Vec<Row>,
    }

    #[test]
    fn force_renew_requires_both_counters_lifetime_and_owned_identity() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-dhcp-reconfigure.json"
        ))
        .unwrap();
        let client = |phase: &str| {
            let capture = captures
                .iter()
                .find(|c| c.phase == phase && c.command == "/ip/dhcp-client/print")
                .unwrap();
            mikrotik_types::deserialize::<DhcpClient>(
                capture
                    .rows
                    .iter()
                    .find(|r| r.get("interface").is_some_and(|v| v == "ether2"))
                    .unwrap(),
            )
            .unwrap()
        };
        let lease = |phase: &str| {
            let capture = captures
                .iter()
                .find(|c| c.phase == phase && c.command == "/ip/dhcp-server/lease/print")
                .unwrap();
            mikrotik_types::deserialize::<DhcpLease>(&capture.rows[0]).unwrap()
        };
        let before = client("before");
        let previous = lease("before");
        let after = client("after-first");
        let current = lease("after-first");
        assert!(advanced(&before, &previous, &after, &current));
        assert!(!advanced(&before, &previous, &before, &previous));
        let mut stale = after.clone();
        stale.reconfigure_last_counter = before.reconfigure_last_counter;
        assert!(!advanced(&before, &previous, &stale, &current));
        let mut stale = current.clone();
        stale.reconfigure_last_sent = previous.reconfigure_last_sent;
        assert!(!advanced(&before, &previous, &after, &stale));
        let mut unrelated = after.clone();
        unrelated.id = None;
        assert!(!advanced(&before, &previous, &unrelated, &current));
        let mut unchanged = after;
        unchanged.expires_after = before.expires_after;
        assert!(!advanced(&before, &previous, &unchanged, &current));
    }
}
