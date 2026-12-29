// SPDX-License-Identifier: MIT OR Apache-2.0

//! Witness an unbound client before restoration instead of requiring recycled server IDs to change.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_types::RouterOsId;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpServer;
use mikrotik_types::primitives::DhcpClientStatus;
use tokio::time::sleep;
use tokio::time::timeout;

use super::super::SERVER;
use super::call;
use super::mutation;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::peers::record;

/// Stop only the owned server, witness actual release, and always restore service.
pub(super) async fn exercise(
    client: &Client,
    server: &Client,
    version: &str,
    id: &RouterOsId,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let before = clients(client, version, report).await?;
    if !before
        .iter()
        .any(|row| row.id.as_ref() == Some(id) && row.status == Some(DhcpClientStatus::Bound) && row.address.is_some())
    {
        return Err(mismatch(
            "/ip/dhcp-client/release",
            "owned lease was not bound before release",
        ));
    }
    let servers = server_rows(server, version, report).await?;
    let mut selected = servers.iter().filter(|row| row.name.as_deref() == Some(SERVER));
    let owned = selected
        .next()
        .ok_or_else(|| mismatch("/ip/dhcp-server/print", "owned server missing"))?;
    if selected.next().is_some() || owned.disabled != Some(false) {
        return Err(mismatch(
            "/ip/dhcp-server/print",
            "owned server is ambiguous or disabled",
        ));
    }
    let server_id = owned
        .id
        .as_ref()
        .ok_or_else(|| mismatch("/ip/dhcp-server/print", "owned server ID missing"))?;
    let result = async {
        call(
            server,
            "/ip/dhcp-server/disable",
            &[("numbers", Some(server_id.as_str()))],
        )
        .await?;
        let stopped = server_rows(server, version, report).await?;
        if !stopped
            .iter()
            .any(|row| row.id.as_ref() == Some(server_id) && row.disabled == Some(true))
        {
            return Err(mismatch("/ip/dhcp-server/disable", "owned server did not stop"));
        }
        commands.push(mutation("/ip/dhcp-server/disable", 2));
        let ready = clients(client, version, report).await?;
        if !ready.iter().any(|row| {
            row.id.as_ref() == Some(id) && row.status == Some(DhcpClientStatus::Bound) && row.address.is_some()
        }) {
            return Err(mismatch(
                "/ip/dhcp-client/release",
                "server stop changed the client before release",
            ));
        }
        call(client, "/ip/dhcp-client/release", &[("numbers", Some(id.as_str()))]).await?;
        let duration = Duration::from_secs(15);
        timeout(duration, async {
            loop {
                let after = clients(client, version, report).await?;
                if released(&before, &after, id) {
                    break Ok::<_, Error>(());
                }
                sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| {
            mismatch(
                "/ip/dhcp-client/release",
                "owned client did not release while server was stopped",
            )
        })?
    }
    .await;
    // Restoration is independent of the main outcome and must never be discarded.
    let restore = restore_server(server, version, server_id, report, commands).await;
    match (result, restore) {
        (Err(error), Err(cleanup)) => {
            report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.into(),
                router: "peer-server".into(),
                message: cleanup.to_string(),
            });
            Err(error)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
        _ => Ok(()),
    }
}

/// Restore the owned server independently and verify its native enabled flag.
async fn restore_server(
    server: &Client,
    version: &str,
    server_id: &RouterOsId,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    call(
        server,
        "/ip/dhcp-server/enable",
        &[("numbers", Some(server_id.as_str()))],
    )
    .await?;
    let rows = server_rows(server, version, report).await?;
    if !rows
        .iter()
        .any(|row| row.id.as_ref() == Some(server_id) && row.disabled == Some(false))
    {
        return Err(mismatch("/ip/dhcp-server/enable", "owned server was not restored"));
    }
    commands.push(mutation("/ip/dhcp-server/enable", 2));
    Ok(())
}

/// Require the same client ID without an address, preserving every independent client and management lease.
fn released(before: &[DhcpClient], after: &[DhcpClient], id: &RouterOsId) -> bool {
    before
        .iter()
        .any(|row| row.id.as_ref() == Some(id) && row.status == Some(DhcpClientStatus::Bound) && row.address.is_some())
        && before.len() == after.len()
        && before.iter().all(|old| {
            after.iter().any(|new| {
                old.id.is_some()
                    && old.id == new.id
                    && old.interface == new.interface
                    && old.disabled == new.disabled
                    && old.add_default_route == new.add_default_route
                    && old.use_peer_dns == new.use_peer_dns
                    && old.use_peer_ntp == new.use_peer_ntp
                    && if old.id.as_ref() == Some(id) {
                        old.status == Some(DhcpClientStatus::Bound)
                            && old.address.is_some()
                            && new
                                .status
                                .as_ref()
                                .is_some_and(|status| status != &DhcpClientStatus::Bound)
                            && new.address.is_none()
                    } else {
                        old.status == new.status && old.address == new.address && old.gateway == new.gateway
                    }
            })
        })
}

/// Capture unbound runtime fields rather than replacing them with a missing-row success.
async fn clients(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<Vec<DhcpClient>> {
    let raw = call(client, "/ip/dhcp-client/print", &[]).await?;
    record::<DhcpClient>(report, version, "/ip/dhcp-client/print", &raw)
}

/// Read native server flags before and after the temporary stop.
async fn server_rows(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<Vec<DhcpServer>> {
    let raw = call(client, "/ip/dhcp-server/print", &[]).await?;
    record::<DhcpServer>(report, version, "/ip/dhcp-server/print", &raw)
}

/// Preserve the exact command without serializing addresses or DHCP authentication material.
fn mismatch(command: &str, message: &str) -> Error {
    Error::StateMismatch {
        command: command.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn released_address_is_required_while_management_and_owner_ids_survive() {
        let selected_id: RouterOsId = "*2".parse().unwrap();
        let management = DhcpClient {
            id: Some("*1".parse().unwrap()),
            interface: Some("ether1".parse().unwrap()),
            address: Some("10.64.1.15/24".parse().unwrap()),
            status: Some(DhcpClientStatus::Bound),
            ..DhcpClient::default()
        };
        let selected = DhcpClient {
            id: Some(selected_id.clone()),
            interface: Some("ether2".parse().unwrap()),
            address: Some("198.51.100.10/24".parse().unwrap()),
            status: Some(DhcpClientStatus::Bound),
            ..DhcpClient::default()
        };
        let before = vec![management, selected];
        let mut after = before.clone();
        assert!(!released(&before, &after, &selected_id));
        after[1].status = Some(DhcpClientStatus::Searching);
        after[1].address = None;
        assert!(released(&before, &after, &selected_id));
        after[0].address = None;
        assert!(!released(&before, &after, &selected_id));
        assert!(!released(&before, &after[..1], &selected_id));
        assert!(!released(&[], &[], &selected_id));
    }
}
