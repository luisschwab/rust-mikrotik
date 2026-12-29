// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require the same delegated prefix in client, binding, pool, and installed route.

use core::net::IpAddr;
use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use mikrotik_types::api::ip::Ipv6DhcpServer;
use mikrotik_types::api::ip::Ipv6DhcpServerBinding;
use mikrotik_types::api::ip::Ipv6Pool;
use mikrotik_types::api::ip::Ipv6Route;
use mikrotik_types::primitives::DhcpClientStatus;
use mikrotik_types::primitives::DhcpDuid;
use mikrotik_types::primitives::DhcpLeaseStatus;
use mikrotik_types::primitives::IpPrefix;
use mikrotik_types::primitives::routing::RouteGateway;
use tokio::time::sleep;
use tokio::time::timeout;

use super::RECEIVED_POOL;
use super::SERVER;
use super::SOURCE_POOL;
use super::call;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;
use crate::schema_audit::peers::refresh;

/// Bound lease and routing convergence independently from finite API calls.
const DEADLINE: Duration = Duration::from_secs(30);

/// Collect synchronized delegation state before checking runtime controls.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    let (raw, binding) = bound(client, version, report).await?;
    refresh(
        &mut commands[0],
        evidence::<Ipv6DhcpClient>(
            "/ipv6/dhcp-client/print",
            &raw,
            CommandExercise::Read { rows: raw.len() },
            6,
        ),
    );
    verified_seed(
        &mut commands[0],
        "/ipv6/dhcp-client/add",
        &[
            "interface",
            "request",
            "pool-name",
            "pool-prefix-length",
            "add-default-route",
            "use-peer-dns",
            "disabled",
        ],
        6,
    );
    let prefix = binding
        .prefix
        .as_ref()
        .ok_or_else(|| missing("/ipv6/dhcp-client/print"))?
        .prefix();
    let duid = binding
        .duid
        .as_ref()
        .ok_or_else(|| missing("/ipv6/dhcp-client/print"))?;
    let (raw, _) = lease(server, version, prefix, duid, report).await?;
    refresh(
        &mut commands[1],
        evidence::<Ipv6DhcpServerBinding>(
            "/ipv6/dhcp-server/binding/print",
            &raw,
            CommandExercise::Read { rows: raw.len() },
            4,
        ),
    );
    configuration(server, version, report, &mut commands[1]).await?;
    effects(client, server, version, prefix, report, commands).await?;
    super::control::collect(client, server, version, report, commands).await
}

/// Verify active server settings and the finite source pool before promoting seed calls.
async fn configuration(
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    entries: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let command = "/ipv6/dhcp-server/print";
    let raw = call(server, command, &[]).await?;
    let pool_argument = if version.starts_with('6') {
        "address-pool"
    } else {
        "prefix-pool"
    };
    if !record::<Ipv6DhcpServer>(report, version, command, &raw)?
        .iter()
        .any(|row| {
            row.name.as_deref() == Some(SERVER)
                && row.interface.as_deref() == Some("ether2")
                && row.disabled == Some(false)
                && row.invalid == Some(false)
                && row
                    .lease_time
                    .is_some_and(|duration| duration.as_duration() == Duration::from_secs(120))
                && if version.starts_with('6') {
                    row.address_pool.as_deref() == Some(SOURCE_POOL)
                } else {
                    row.prefix_pool.as_deref() == Some(SOURCE_POOL)
                }
        })
    {
        return Err(missing(command));
    }
    refresh(
        entries,
        evidence::<Ipv6DhcpServer>(command, &raw, CommandExercise::Read { rows: raw.len() }, 6),
    );
    verified_seed(
        entries,
        "/ipv6/dhcp-server/add",
        &["name", "interface", pool_argument, "lease-time", "disabled"],
        6,
    );
    let command = "/ipv6/pool/print";
    let raw = call(server, command, &[]).await?;
    if !record::<Ipv6Pool>(report, version, command, &raw)?.iter().any(|pool| {
        pool.name.as_deref() == Some(SOURCE_POOL)
            && pool
                .prefix
                .as_ref()
                .is_some_and(|prefix| prefix.as_str() == "2001:db8:600::/56")
            && pool.prefix_length == Some(64)
    }) {
        return Err(missing(command));
    }
    refresh(
        entries,
        evidence::<Ipv6Pool>(command, &raw, CommandExercise::Read { rows: raw.len() }, 3),
    );
    verified_seed(entries, "/ipv6/pool/add", &["name", "prefix", "prefix-length"], 3);
    Ok(())
}

/// An unrelated interface or a stale zero lifetime cannot establish delegation.
pub(super) async fn bound(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
) -> Result<(Vec<Row>, Ipv6DhcpClient)> {
    let command = "/ipv6/dhcp-client/print";
    timeout(DEADLINE, async {
        loop {
            let raw = call(client, command, &[]).await?;
            if let Some(client) = record::<Ipv6DhcpClient>(report, version, command, &raw)?
                .into_iter()
                .find(bound_options)
            {
                break Result::Ok((raw, client));
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.to_owned(),
        duration: DEADLINE,
    })?
}

/// Require the explicit client policy and a live prefix from the owned subnet.
fn bound_options(client: &Ipv6DhcpClient) -> bool {
    client.disabled == Some(false)
        && client.invalid == Some(false)
        && client.interface.as_deref() == Some("ether2")
        && client.status == Some(DhcpClientStatus::Bound)
        && client.pool_name.as_deref() == Some(RECEIVED_POOL)
        && client.pool_prefix_length == Some(64)
        && client.add_default_route == Some(false)
        && client.use_peer_dns == Some(false)
        && client.request.as_deref() == Some("prefix")
        && client.duid.is_some()
        && client.prefix.as_ref().is_some_and(|prefix| {
            owned_prefix(prefix.prefix()) && prefix.expires_after().as_duration() > Duration::ZERO
        })
}

/// Accept only /64 delegations from the finite owned /56 documentation subnet.
fn owned_prefix(prefix: &IpPrefix) -> bool {
    let IpAddr::V6(address) = prefix.address() else {
        return false;
    };
    let bytes = address.octets();
    prefix.prefix_length() == 64 && bytes[..7] == [0x20, 0x01, 0x0d, 0xb8, 0x06, 0x00, 0x00]
}

/// The same DUID and delegated network must appear in the owned server's binding.
pub(super) async fn lease(
    server: &Client,
    version: &str,
    prefix: &IpPrefix,
    duid: &DhcpDuid,
    report: &mut SchemaAuditReport,
) -> Result<(Vec<Row>, Ipv6DhcpServerBinding)> {
    let command = "/ipv6/dhcp-server/binding/print";
    timeout(DEADLINE, async {
        loop {
            let raw = call(server, command, &[]).await?;
            if let Some(binding) = record::<Ipv6DhcpServerBinding>(report, version, command, &raw)?
                .into_iter()
                .find(|binding| {
                    binding.active_server.as_deref() == Some(SERVER)
                        && binding.status == Some(DhcpLeaseStatus::Bound)
                        && binding.address.as_ref() == Some(prefix)
                        && binding.duid.as_ref().is_some_and(|id| matching_duid(version, duid, id))
                        && binding
                            .expires_after
                            .is_some_and(|expiry| expiry.as_duration() > Duration::ZERO)
                })
            {
                break Result::Ok((raw, binding));
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.to_owned(),
        duration: DEADLINE,
    })?
}

/// v6 captures render DUID-LL bindings as their Ethernet payload, without the header.
fn matching_duid(version: &str, client: &DhcpDuid, binding: &DhcpDuid) -> bool {
    client == binding
        || (version.starts_with('6') && client.payload().strip_prefix("00030001") == Some(binding.payload()))
}

/// Require the matching dynamic pool and active route, rather than just a bound label.
pub(super) async fn effects(
    client: &Client,
    server: &Client,
    version: &str,
    prefix: &IpPrefix,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    let (_, binding) = bound(client, version, report).await?;
    let duid = binding
        .duid
        .as_ref()
        .ok_or_else(|| missing("/ipv6/dhcp-client/print"))?;
    let (_, lease) = lease(server, version, prefix, duid, report).await?;
    let address = lease
        .client_address
        .ok_or_else(|| missing("/ipv6/dhcp-server/binding/print"))?;
    timeout(DEADLINE, async {
        loop {
            let pools = call(client, "/ipv6/pool/print", &[]).await?;
            let pool_matches = record::<Ipv6Pool>(report, version, "/ipv6/pool/print", &pools)?
                .iter()
                .any(|pool| {
                    pool.name.as_deref() == Some(RECEIVED_POOL)
                        && pool.dynamic == Some(true)
                        && pool.prefix.as_ref() == Some(prefix)
                        && pool
                            .valid_lifetime
                            .or(pool.expires_after)
                            .is_some_and(|time| time.as_duration() > Duration::ZERO)
                });
            let routes = call(server, "/ipv6/route/print", &[]).await?;
            let route_matches = record::<Ipv6Route>(report, version, "/ipv6/route/print", &routes)?
                .iter()
                .any(|route| {
                    route.dst_address.as_ref() == Some(prefix)
                        && route.active == Some(true)
                        && route.dynamic == Some(true)
                        && route.gateway.as_ref().and_then(RouteGateway::next_hop).is_some_and(
                            |(next_hop, interface)| {
                                next_hop == IpAddr::V6(address)
                                    && interface.as_ref().is_some_and(|name| name.as_str() == "ether2")
                            },
                        )
                        && (!version.starts_with('7') || route.dhcp == Some(true))
                });
            if pool_matches && route_matches {
                refresh(
                    &mut commands[0],
                    evidence::<Ipv6Pool>(
                        "/ipv6/pool/print",
                        &pools,
                        CommandExercise::Read { rows: pools.len() },
                        4,
                    ),
                );
                refresh(
                    &mut commands[1],
                    evidence::<Ipv6Route>(
                        "/ipv6/route/print",
                        &routes,
                        CommandExercise::Read { rows: routes.len() },
                        4,
                    ),
                );
                break Result::Ok(());
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: "/ipv6/route/print".to_owned(),
        duration: DEADLINE,
    })?
}

/// Promote an accepted seed only after its matching readback postconditions pass.
fn verified_seed(entries: &mut [CommandCoverage], command: &str, arguments: &[&str], assertions: usize) {
    if let Some(entry) = entries.iter_mut().find(|entry| entry.command == command) {
        entry.assertions = assertions;
        entry.exercise = CommandExercise::ProbedMutation { assertions };
        entry
            .verified_arguments
            .extend(arguments.iter().map(|name| (*name).to_owned()));
    }
}

/// Retain the exact endpoint whose owned state did not satisfy the fixture.
pub(super) fn missing(command: &str) -> Error {
    Error::Io(io::Error::other(format!(
        "{command}: owned DHCPv6 state was not verified"
    )))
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
        command: String,
        rows: Vec<Row>,
    }

    #[test]
    fn captured_delegations_require_the_owned_link_pool_and_version_specific_identity() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-dhcpv6-live.json"
        ))
        .unwrap();
        for version in ["6.49.22", "7.24.5"] {
            let client = captures
                .iter()
                .find(|c| c.router_os_version == version && c.command == "/ipv6/dhcp-client/print")
                .unwrap();
            let binding = captures
                .iter()
                .find(|c| c.router_os_version == version && c.command == "/ipv6/dhcp-server/binding/print")
                .unwrap();
            let client: Ipv6DhcpClient = mikrotik_types::deserialize(&client.rows[0]).unwrap();
            let binding: Ipv6DhcpServerBinding = mikrotik_types::deserialize(&binding.rows[0]).unwrap();
            assert!(bound_options(&client));
            assert!(matching_duid(
                version,
                client.duid.as_ref().unwrap(),
                binding.duid.as_ref().unwrap()
            ));
            if version.starts_with('6') {
                assert!(!matching_duid(
                    "7.24.5",
                    client.duid.as_ref().unwrap(),
                    binding.duid.as_ref().unwrap()
                ));
            }
            let mut unrelated = client;
            unrelated.interface = Some("ether1".to_owned());
            assert!(!bound_options(&unrelated));
        }
        for prefix in ["2001:db8:700::/64", "192.0.2.0/24", "2001:db8:600::/56"] {
            assert!(!owned_prefix(&prefix.parse().unwrap()));
        }
    }

    #[tokio::test]
    async fn captured_delegation_requires_a_matching_dynamic_pool_and_route() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-dhcpv6-live.json"
        ))
        .unwrap();
        for version in ["6.49.22", "7.24.5"] {
            let replay = |path: &'static str| {
                let capture = captures
                    .iter()
                    .find(|c| c.router_os_version == version && c.command == path)
                    .unwrap();
                Exchange::rows(path, &capture.rows)
            };
            let client = Router::start(vec![replay("/ipv6/dhcp-client/print"), replay("/ipv6/pool/print")]).await;
            let server = Router::start(vec![
                replay("/ipv6/dhcp-server/binding/print"),
                replay("/ipv6/route/print"),
            ])
            .await;
            let mut commands = [Vec::new(), Vec::new()];
            let mut report = SchemaAuditReport::default();
            effects(
                &client.client().await,
                &server.client().await,
                version,
                &"2001:db8:600::/64".parse().unwrap(),
                &mut report,
                &mut commands,
            )
            .await
            .unwrap();
            assert_eq!(commands[0][0].command, "/ipv6/pool/print");
            assert_eq!(commands[1][0].command, "/ipv6/route/print");
            assert_eq!(report.observations.len(), 4);
            assert!(report.decode_failures.is_empty());
            assert_eq!(client.requests().await.len(), 2);
            assert_eq!(server.requests().await.len(), 2);
        }
    }
}
