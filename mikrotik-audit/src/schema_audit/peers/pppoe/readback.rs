// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require a fully connected session, matching peer identities, and scalar readbacks.

use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::interface::PppoeClientInterface;
use mikrotik_types::api::interface::PppoeClientMonitor;
use mikrotik_types::api::interface::PppoeConnectionStatus;
use mikrotik_types::api::interface::PppoeServerInterface;
use mikrotik_types::api::service::PppActive;
use mikrotik_types::api::service::PppCallerId;
use mikrotik_types::api::service::PppService;
use mikrotik_types::primitives::MacAddress;
use tokio::time::sleep;
use tokio::time::timeout;

use super::CLIENT;
use super::USER;
use super::call;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::getters;
use crate::schema_audit::peers::record;

/// PPP authentication and IP negotiation can span several monitor phases.
const CONVERGENCE: Duration = Duration::from_secs(60);
/// Server's PPP address, separate from its management and underlying Ethernet addresses.
const SERVER_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
/// Client's PPP address.
const CLIENT_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));

/// Record successful endpoint evidence before attempting later getters.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<PppActive> {
    let client_mac = ethernet_mac(client, version, report).await?;
    let server_mac = ethernet_mac(server, version, report).await?;
    let (client_raw, active_raw) = connected(client, server, version, client_mac, report).await?;
    let session = record::<PppActive>(report, version, "/ppp/active/print", &active_raw)?
        .into_iter()
        .find(|row| row.name.as_deref() == Some(USER))
        .filter(|row| row.id.is_some() && row.session_id.is_some())
        .ok_or_else(|| mismatch("/ppp/active/print"))?;
    commands[0].push(evidence::<PppoeClientInterface>(
        "/interface/pppoe-client/print",
        &client_raw,
        CommandExercise::Read { rows: client_raw.len() },
        4,
    ));
    commands[1].push(evidence::<PppActive>(
        "/ppp/active/print",
        &active_raw,
        CommandExercise::Read { rows: active_raw.len() },
        4,
    ));
    let path = "/interface/pppoe-server/print";
    let (server_raw, interface) = server_interface(server, version, client_mac, report).await?;
    commands[1].push(evidence::<PppoeServerInterface>(
        path,
        &server_raw,
        CommandExercise::Read { rows: server_raw.len() },
        4,
    ));
    let path = "/interface/pppoe-client/monitor";
    let monitor_raw = call(client, path, &[("numbers", Some(CLIENT)), ("once", None)]).await?;
    let monitors = record::<PppoeClientMonitor>(report, version, path, &monitor_raw)?;
    if !monitors.iter().any(|row| {
        row.status == Some(PppoeConnectionStatus::Connected)
            && row.local_address == Some(CLIENT_ADDRESS)
            && row.remote_address == Some(SERVER_ADDRESS)
            && row.ac_mac == Some(server_mac)
            && row.service_name.as_deref() == Some(USER)
            && row.mtu.is_some_and(|mtu| mtu > 0)
            && row.mtu == interface.mtu
            && row.mru.is_some_and(|mru| mru > 0)
            && row.mru == interface.mru
    }) {
        return Err(mismatch(path));
    }
    commands[0].push(evidence::<PppoeClientMonitor>(
        path,
        &monitor_raw,
        CommandExercise::Read {
            rows: monitor_raw.len(),
        },
        7,
    ));
    collect_getters(client, server, &client_raw, &server_raw, &active_raw, commands).await;
    Ok(session)
}

/// Authentication can precede publication of the running dynamic interface.
async fn server_interface(
    server: &Client,
    version: &str,
    client_mac: MacAddress,
    report: &mut SchemaAuditReport,
) -> Result<(Vec<Row>, PppoeServerInterface)> {
    let path = "/interface/pppoe-server/print";
    timeout(CONVERGENCE, async {
        loop {
            let raw = call(server, path, &[]).await?;
            let interfaces = record::<PppoeServerInterface>(report, version, path, &raw)?;
            if let Some(interface) = interfaces.into_iter().find(|row| {
                row.user.as_deref() == Some(USER)
                    && row.dynamic == Some(true)
                    && row.running == Some(true)
                    && row.remote_address == Some(client_mac)
            }) {
                return Ok((raw, interface));
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .map_err(|_| mismatch(path))?
}

/// Check stable scalar properties against the same typed endpoint rows.
async fn collect_getters(
    client: &Client,
    server: &Client,
    client_raw: &[Row],
    server_raw: &[Row],
    active_raw: &[Row],
    commands: &mut [Vec<CommandCoverage>; 2],
) {
    for (index, peer, print, rows, fields) in [
        (
            0,
            client,
            "/interface/pppoe-client/print",
            client_raw,
            &[
                "name",
                "interface",
                "user",
                "service-name",
                "max-mtu",
                "max-mru",
                "running",
                "disabled",
            ][..],
        ),
        (
            1,
            server,
            "/interface/pppoe-server/print",
            server_raw,
            &[
                "name",
                "user",
                "service",
                "remote-address",
                "mtu",
                "mru",
                "running",
                "dynamic",
            ][..],
        ),
        (
            1,
            server,
            "/ppp/active/print",
            active_raw,
            &[
                "name",
                "service",
                "address",
                "caller-id",
                "session-id",
                "radius",
                "limit-bytes-in",
                "limit-bytes-out",
            ][..],
        ),
    ] {
        commands[index].push(getters::probe(peer, print, rows, fields).await);
    }
}

/// Authenticate both sides and wait for IP negotiation, rather than accepting an early link phase.
async fn connected(
    client: &Client,
    server: &Client,
    version: &str,
    client_mac: MacAddress,
    report: &mut SchemaAuditReport,
) -> Result<(Vec<Row>, Vec<Row>)> {
    timeout(CONVERGENCE, async {
        loop {
            let client_path = "/interface/pppoe-client/print";
            let client_raw = call(client, client_path, &[]).await?;
            let ready = record::<PppoeClientInterface>(report, version, client_path, &client_raw)?
                .iter()
                .any(|row| {
                    row.name.as_ref().is_some_and(|name| name.as_str() == CLIENT)
                        && row.running == Some(true)
                        && row.disabled == Some(false)
                        && row.user.as_deref() == Some(USER)
                        && row.service_name.as_deref() == Some(USER)
                });
            let path = "/ppp/active/print";
            let active_raw = call(server, path, &[]).await?;
            let active = record::<PppActive>(report, version, path, &active_raw)?
                .iter()
                .any(|row| {
                    row.name.as_deref() == Some(USER)
                        && row.service == Some(PppService::Pppoe)
                        && row.address == Some(CLIENT_ADDRESS)
                        && row.caller_id == Some(PppCallerId::Mac(client_mac))
                });
            if ready && active {
                return Ok((client_raw, active_raw));
            }
            sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .map_err(|_| mismatch("/interface/pppoe-client/print: negotiation deadline"))?
}

/// Actual MAC addresses come from the owned guests, never from inferred naming rules.
async fn ethernet_mac(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<MacAddress> {
    let path = "/interface/ethernet/print";
    let raw = call(client, path, &[]).await?;
    record::<EthernetInterface>(report, version, path, &raw)?
        .into_iter()
        .find(|row| row.name.as_ref().is_some_and(|name| name.as_str() == "ether2"))
        .and_then(|row| row.mac_address)
        .ok_or_else(|| mismatch(path))
}

/// Postconditions include the exact command without copying router values.
fn mismatch(command: &str) -> Error {
    Error::Io(io::Error::other(format!("{command}: owned PPPoE postcondition failed")))
}
