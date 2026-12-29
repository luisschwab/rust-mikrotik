// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require established sessions and learned prefixes, not just accepted setup calls.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::ip::Route;
use mikrotik_types::api::routing::BgpAdvertisement;
use mikrotik_types::api::routing::BgpPeer;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::api::routing::RoutingRoute;
use tokio::time::sleep;
use tokio::time::timeout;

use super::INSTANCE;
use super::call;
use super::fixtures::PREFIXES;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Bound establishment and route propagation on the isolated virtual link.
const CONVERGENCE: Duration = Duration::from_secs(60);

/// Retain both endpoint shapes with strict decoding and positive protocol state.
pub(super) async fn collect(
    client: &Client,
    version: &str,
    index: usize,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let v6 = version.starts_with('6');
    let command = if v6 {
        "/routing/bgp/peer/print"
    } else {
        "/routing/bgp/session/print"
    };
    let raw = timeout(CONVERGENCE, async {
        loop {
            let raw = call(client, command, &[]).await?;
            let established = if v6 {
                record::<BgpPeer>(report, version, command, &raw)?
                    .iter()
                    .any(|row| row.established == Some(true) && row.instance.as_deref() == Some(INSTANCE))
            } else {
                record::<BgpSession>(report, version, command, &raw)?
                    .iter()
                    .any(|row| row.established == Some(true) && row.instance.as_deref() == Some(INSTANCE))
            };
            if established {
                break Result::Ok(raw);
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.to_owned(),
        duration: CONVERGENCE,
    })??;
    let exercise = CommandExercise::Read { rows: raw.len() };
    commands.push(if v6 {
        evidence::<BgpPeer>(command, &raw, exercise, 1)
    } else {
        evidence::<BgpSession>(command, &raw, exercise, 1)
    });
    let command = if v6 { "/ip/route/print" } else { "/routing/route/print" };
    let raw = route(client, version, index, report).await?;
    let exercise = CommandExercise::Read { rows: raw.len() };
    commands.push(if v6 {
        evidence::<Route>(command, &raw, exercise, 2)
    } else {
        evidence::<RoutingRoute>(command, &raw, exercise, 2)
    });
    let raw = super::advertisements::rows(client, version, index, report).await?;
    commands.push(evidence::<BgpAdvertisement>(
        "/routing/bgp/advertisements/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        3,
    ));
    if v6 {
        super::advertisements::getters(client, &raw, commands).await?;
    }
    Ok(())
}

/// Require the remote originated prefix to be active and learned through BGP.
pub(super) async fn route(
    client: &Client,
    version: &str,
    index: usize,
    report: &mut SchemaAuditReport,
) -> Result<Vec<Row>> {
    let v6 = version.starts_with('6');
    let command = if v6 { "/ip/route/print" } else { "/routing/route/print" };
    let expected = PREFIXES[1 - index];
    timeout(CONVERGENCE, async {
        loop {
            let raw = call(client, command, &[]).await?;
            let learned = if v6 {
                record::<Route>(report, version, command, &raw)?.iter().any(|row| {
                    row.bgp == Some(true)
                        && row.active == Some(true)
                        && row
                            .dst_address
                            .as_ref()
                            .is_some_and(|prefix| prefix.to_string() == expected)
                })
            } else {
                record::<RoutingRoute>(report, version, command, &raw)?
                    .iter()
                    .any(|row| {
                        row.active == Some(true)
                            && row
                                .dst_address
                                .as_ref()
                                .is_some_and(|prefix| prefix.to_string() == expected)
                            && row.bgp == Some(true)
                    })
            };
            if learned {
                break Result::Ok(raw);
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.to_owned(),
        duration: CONVERGENCE,
    })?
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        side: String,
        rows: Vec<Row>,
    }

    #[tokio::test]
    async fn established_peers_must_learn_the_remote_prefix_and_advertise_the_local_one() {
        let peers: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-bgp-peers.json"
        ))
        .unwrap();
        let advertisements: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-bgp-advertisements.json"
        ))
        .unwrap();
        for (version, session, route_path) in [
            ("6.49.22", "/routing/bgp/peer/print", "/ip/route/print"),
            ("7.24.5", "/routing/bgp/session/print", "/routing/route/print"),
        ] {
            let selected = |c: &&Capture| c.router_os_version == version && c.side == "client";
            let peer = &peers.iter().find(selected).unwrap().rows;
            let advertised = &advertisements.iter().find(selected).unwrap().rows;
            let mut script = vec![
                Exchange::rows(session, peer),
                Exchange::reply(
                    route_path,
                    &[&["!re", "=active=true", "=bgp=true", "=dst-address=198.51.100.0/24"]],
                ),
                Exchange::reply(
                    route_path,
                    &[&["!re", "=active=true", "=bgp=true", "=dst-address=198.51.101.0/24"]],
                ),
            ];
            if version.starts_with('7') {
                script.push(Exchange::rows(session, peer));
            }
            script.push(Exchange::rows("/routing/bgp/advertisements/print", advertised));
            if version.starts_with('6') {
                for field in ["prefix", "nexthop", "origin", "peer"] {
                    script.push(Exchange::returning(
                        "/routing/bgp/advertisements/get",
                        &advertised[0][field],
                    ));
                }
            }
            let router = Router::start(script).await;
            let mut commands = Vec::new();
            let mut report = SchemaAuditReport::default();
            collect(&router.client().await, version, 0, &mut report, &mut commands)
                .await
                .unwrap();
            assert_eq!(commands[1].command, route_path);
            assert_eq!(commands[2].assertions, 3);
            let requests = router.requests().await;
            assert_eq!(requests[1][0], requests[2][0]);
            if version.starts_with('6') {
                assert_eq!(commands[3].verified_properties.len(), 4);
                assert!(requests[3].contains(&"=peer=audit-live-peer".into()));
            } else {
                assert_eq!(requests[4].len(), 1);
            }
        }
    }
}
