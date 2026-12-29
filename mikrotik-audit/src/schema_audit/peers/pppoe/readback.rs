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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn captured_sessions_match_both_peers_monitor_and_scalar_getters() {
        let captures: BTreeMap<String, BTreeMap<String, Vec<Row>>> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-pppoe-live.json"
        ))
        .unwrap();
        for (version, rows) in [("6.49.22", &captures["v6"]), ("7.24.5", &captures["v7"])] {
            let (client, server) = transcript(rows);
            let client = Router::start(client).await;
            let server = Router::start(server).await;
            let mut commands = [Vec::new(), Vec::new()];
            let mut report = SchemaAuditReport::default();
            let session = collect(
                &client.client().await,
                &server.client().await,
                version,
                &mut report,
                &mut commands,
            )
            .await
            .unwrap();
            assert_eq!(session.address, Some(CLIENT_ADDRESS));
            assert!(report.decode_failures.is_empty());
            let getters: Vec<_> = commands
                .iter()
                .flatten()
                .filter(|e| e.command.ends_with("/get"))
                .collect();
            assert_eq!(getters.len(), 3);
            for getter in getters {
                assert_eq!(getter.verified_properties.len(), 8, "{}", getter.command);
            }
            assert!(client.requests().await[2].contains(&"=once=".to_owned()));
            assert_eq!(server.requests().await.len(), 19);
        }
    }

    fn transcript(rows: &BTreeMap<String, Vec<Row>>) -> (Vec<Exchange>, Vec<Exchange>) {
        let client_path = "/interface/pppoe-client/print";
        let server_path = "/interface/pppoe-server/print";
        let active = "/ppp/active/print";
        let monitor = "/interface/pppoe-client/monitor";
        let mut client = vec![
            Exchange::reply(
                "/interface/ethernet/print",
                &[&["!re", "=name=ether2", "=mac-address=02:52:00:00:00:02"]],
            ),
            Exchange::rows(client_path, &rows[client_path]),
            Exchange::rows(monitor, &rows[monitor]),
        ];
        let mut server = vec![
            Exchange::reply(
                "/interface/ethernet/print",
                &[&["!re", "=name=ether2", "=mac-address=02:52:00:01:00:02"]],
            ),
            Exchange::rows(active, &rows[active]),
            Exchange::rows(server_path, &rows[server_path]),
        ];
        for key in [
            "name",
            "interface",
            "user",
            "service-name",
            "max-mtu",
            "max-mru",
            "running",
            "disabled",
        ] {
            client.push(Exchange::returning(
                "/interface/pppoe-client/get",
                &rows[client_path][0][key],
            ));
        }
        for key in [
            "name",
            "user",
            "service",
            "remote-address",
            "mtu",
            "mru",
            "running",
            "dynamic",
        ] {
            server.push(Exchange::returning(
                "/interface/pppoe-server/get",
                &rows[server_path][0][key],
            ));
        }
        for key in [
            "name",
            "service",
            "address",
            "caller-id",
            "session-id",
            "radius",
            "limit-bytes-in",
            "limit-bytes-out",
        ] {
            server.push(Exchange::returning("/ppp/active/get", &rows[active][0][key]));
        }

        (client, server)
    }

    #[tokio::test]
    async fn removal_needs_a_new_session_before_the_disable_and_enable_cycle() {
        let mut captures: BTreeMap<String, BTreeMap<String, Vec<Row>>> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-pppoe-live.json"
        ))
        .unwrap();
        let mut rows = captures.remove("v7").unwrap();
        let active = "/ppp/active/print";
        let original: PppActive = mikrotik_types::deserialize(&rows[active][0]).unwrap();
        let number = original.id.as_ref().unwrap().as_str();
        for stale in [true, false] {
            let mut replacement = rows[active][0].clone();
            replacement.insert(".id".into(), "*A".into());
            if !stale {
                replacement.insert("session-id".into(), "0x81000001".into());
            }
            rows.insert(active.into(), vec![replacement.clone()]);
            let (mut client, mut server) = transcript(&rows);
            server.insert(0, Exchange::reply("/ppp/active/remove", &[]));
            if !stale {
                client.extend([
                    Exchange::reply("/interface/pppoe-client/disable", &[]),
                    Exchange::reply(
                        "/interface/pppoe-client/print",
                        &[&["!re", "=name=audit-pppoe-client", "=disabled=true", "=running=false"]],
                    ),
                    Exchange::reply("/interface/pppoe-client/enable", &[]),
                ]);
                server.extend([
                    Exchange::reply(active, &[]),
                    Exchange::reply("/interface/pppoe-server/print", &[]),
                ]);
                replacement.insert(".id".into(), "*B".into());
                replacement.insert("session-id".into(), "0x81000002".into());
                rows.insert(active.into(), vec![replacement]);
                let (restored, redial) = transcript(&rows);
                client.extend(restored);
                server.extend(redial);
            }
            let client = Router::start(client).await;
            let server = Router::start(server).await;
            let mut commands = [Vec::new(), Vec::new()];
            let outcome = super::super::controls::exercise(
                &client.client().await,
                &server.client().await,
                "7.24.5",
                original.clone(),
                &mut SchemaAuditReport::default(),
                &mut commands,
            )
            .await;
            assert_eq!(outcome.is_err(), stale, "{outcome:?}");
            let mutations: Vec<_> = commands
                .iter()
                .flatten()
                .filter(|c| matches!(c.exercise, CommandExercise::ProbedMutation { .. }))
                .map(|c| c.command.as_str())
                .collect();
            if stale {
                assert!(mutations.is_empty());
            } else {
                assert_eq!(
                    mutations,
                    [
                        "/interface/pppoe-client/disable",
                        "/interface/pppoe-client/enable",
                        "/ppp/active/remove"
                    ]
                );
            }
            assert!(server.requests().await[0].contains(&format!("=numbers={number}")));
            assert!(!client.requests().await.is_empty());
        }
    }
}
