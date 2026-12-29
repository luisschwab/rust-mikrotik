// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require received options and matching active leases, then verify runtime controls.

use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::DhcpServer;
use mikrotik_types::api::ip::DhcpServerNetwork;
use mikrotik_types::primitives::DhcpClientStatus;
use mikrotik_types::primitives::DhcpLeaseStatus;
use mikrotik_types::primitives::MacAddress;
use tokio::time::sleep;
use tokio::time::timeout;

use super::HOSTNAME;
use super::SERVER;
use super::call;
use super::fixtures::LEASE_SCRIPT;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Bound initial binding and each control operation separately.
const CONVERGENCE: Duration = Duration::from_secs(30);
/// Explicit addresses advertised by the owned server.
const PRIMARY: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
/// Second DNS and NTP option value.
const SECONDARY: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));

/// Keep evidence for each successful endpoint before checking later transitions.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    let raw = call(client, "/interface/ethernet/print", &[]).await?;
    let mac = record::<EthernetInterface>(report, version, "/interface/ethernet/print", &raw)?
        .into_iter()
        .find(|row| row.name.as_ref().is_some_and(|name| name.as_str() == "ether2"))
        .and_then(|row| row.mac_address)
        .ok_or_else(|| missing("/interface/ethernet/print"))?;
    let (raw, _) = bound(client, version, report).await?;
    commands[0].push(evidence::<DhcpClient>(
        "/ip/dhcp-client/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        5,
    ));
    let (raw, _) = lease(server, version, mac, report).await?;
    commands[1].push(evidence::<DhcpLease>(
        "/ip/dhcp-server/lease/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        4,
    ));
    let raw = call(server, "/ip/dhcp-server/print", &[]).await?;
    if !record::<DhcpServer>(report, version, "/ip/dhcp-server/print", &raw)?
        .iter()
        .any(|row| {
            row.name.as_deref() == Some(SERVER)
                && row.disabled == Some(false)
                && row.invalid == Some(false)
                && row
                    .lease_script
                    .as_ref()
                    .is_some_and(|script| script.expose_secret() == LEASE_SCRIPT.as_bytes())
                && (version.starts_with('6')
                    || row.address_lists.iter().map(ToString::to_string).collect::<Vec<_>>()
                        == ["auditCaptureBound", "auditCapturePeer"])
        })
    {
        return Err(missing("/ip/dhcp-server/print"));
    }
    commands[1].push(evidence::<DhcpServer>(
        "/ip/dhcp-server/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        5,
    ));
    let raw = call(server, "/ip/dhcp-server/network/print", &[]).await?;
    if !record::<DhcpServerNetwork>(report, version, "/ip/dhcp-server/network/print", &raw)?
        .iter()
        .any(|row| {
            row.address
                .as_ref()
                .is_some_and(|prefix| prefix.as_str() == "198.51.100.0/24")
                && row.ntp_server == [PRIMARY, SECONDARY]
                && row.dns_server == [PRIMARY, SECONDARY]
                && row.wins_server == [IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3))]
                && row.caps_manager
                    == [
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)),
                        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
                    ]
        })
    {
        return Err(missing("/ip/dhcp-server/network/print"));
    }
    commands[1].push(evidence::<DhcpServerNetwork>(
        "/ip/dhcp-server/network/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        4,
    ));
    super::control::collect(client, server, version, mac, report, commands).await
}

/// Require all received options on the owned interface before accepting a binding.
pub(super) async fn bound(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
) -> Result<(Vec<Row>, DhcpClient)> {
    let command = "/ip/dhcp-client/print";
    timeout(CONVERGENCE, async {
        loop {
            let raw = call(client, command, &[]).await?;
            if let Some(row) = record::<DhcpClient>(report, version, command, &raw)?
                .into_iter()
                .find(bound_options)
            {
                break Result::Ok((raw, row));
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

/// A host address must belong to the finite owned pool, not the management subnet.
pub(super) fn in_pool(address: IpAddr) -> bool {
    let IpAddr::V4(address) = address else {
        return false;
    };
    let octets = address.octets();
    octets[..3] == [198, 51, 100] && (10..=20).contains(&octets[3])
}

/// Another interface or a partial set of options cannot satisfy the fixture.
fn bound_options(row: &DhcpClient) -> bool {
    row.interface
        .as_ref()
        .is_some_and(|interface| interface.as_str() == "ether2")
        && row.status == Some(DhcpClientStatus::Bound)
        && row
            .address
            .as_ref()
            .is_some_and(|prefix| prefix.prefix_length() == 24 && in_pool(prefix.address()))
        && row.gateway == Some(PRIMARY)
        && row.primary_dns == Some(PRIMARY)
        && row.secondary_dns == Some(SECONDARY)
        && row.primary_ntp == Some(PRIMARY)
        && row.secondary_ntp == Some(SECONDARY)
        && row.caps_managers
            == [
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
            ]
        && row.use_peer_dns == Some(false)
        && row.use_peer_ntp == Some(false)
}

/// Require the active lease to identify the actual virtual client's MAC and hostname.
pub(super) async fn lease(
    server: &Client,
    version: &str,
    mac: MacAddress,
    report: &mut SchemaAuditReport,
) -> Result<(Vec<Row>, DhcpLease)> {
    let command = "/ip/dhcp-server/lease/print";
    timeout(CONVERGENCE, async {
        loop {
            let raw = call(server, command, &[]).await?;
            if let Some(row) = record::<DhcpLease>(report, version, command, &raw)?
                .into_iter()
                .find(|row| {
                    row.active_server.as_deref() == Some(SERVER)
                        && row.status == Some(DhcpLeaseStatus::Bound)
                        && row.active_mac_address == Some(mac)
                        && row.mac_address == Some(mac)
                        && row.host_name.as_deref() == Some(HOSTNAME)
                        && row.active_address.is_some_and(in_pool)
                })
            {
                break Result::Ok((raw, row));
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

/// Report command-local postconditions without raw response values.
pub(super) fn missing(command: &str) -> Error {
    Error::Io(io::Error::other(format!(
        "{command}: owned DHCP fixture state is missing"
    )))
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use mikrotik_types::api::ip::DhcpClient;
    use serde::Deserialize;

    use super::bound_options;
    use super::in_pool;

    #[test]
    fn captured_bindings_require_owned_interface_and_complete_received_options() {
        #[derive(Deserialize)]
        struct Capture {
            row: Row,
        }
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-dhcp-client-caps-managers.json"
        ))
        .unwrap();
        assert_eq!(captures.len(), 3);
        for capture in captures {
            let row: DhcpClient = mikrotik_types::deserialize(&capture.row).unwrap();
            assert!(bound_options(&row));
            for field in [
                "address",
                "gateway",
                "primary-dns",
                "secondary-dns",
                "primary-ntp",
                "secondary-ntp",
                "status",
                "caps-managers",
            ] {
                let mut sparse = capture.row.clone();
                sparse.remove(field);
                let row = mikrotik_types::deserialize(&sparse).unwrap();
                assert!(!bound_options(&row), "missing {field} passed the binding guard");
            }
            let mut foreign = capture.row;
            foreign.insert("interface".into(), "ether1".into());
            assert!(!bound_options(&mikrotik_types::deserialize(&foreign).unwrap()));
        }
    }

    #[test]
    fn dhcp_pool_checks_exclude_management_other_subnets_and_ipv6() {
        for address in ["198.51.100.10", "198.51.100.20"] {
            assert!(in_pool(address.parse().unwrap()));
        }
        for address in [
            "198.51.100.9",
            "198.51.100.21",
            "192.0.2.1",
            "198.51.101.10",
            "2001:db8::1",
        ] {
            assert!(!in_pool(address.parse().unwrap()));
        }
    }
}
