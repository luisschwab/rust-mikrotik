// SPDX-License-Identifier: MIT OR Apache-2.0

//! Active session evidence collected concurrently with finite owned traffic.

use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::tool::BandwidthServerSession;
use mikrotik_types::api::tool::BandwidthTestDirection;
use mikrotik_types::api::tool::BandwidthTestProgress;
use mikrotik_types::api::tool::BandwidthTestProtocol;
use mikrotik_types::primitives::BandwidthTestStatus;
use tokio::time::sleep;
use tokio::time::timeout;

use super::SchemaAuditReport;
use super::evidence;
use super::record;
use crate::Error;
use crate::Result;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;

/// Exact endpoint whose rows exist only during an active bandwidth request.
const SESSIONS: &str = "/tool/bandwidth-server/session/print";
/// Finite client operation that creates the owned server session.
const BANDWIDTH: &str = "/tool/bandwidth-test";

/// Drive client traffic and server reads together; neither operation is detached.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    password: &str,
    report: &mut SchemaAuditReport,
    client_commands: &mut Vec<CommandCoverage>,
    server_commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let mut all_progress = Vec::new();
    let mut all_sessions = Vec::new();
    let mut completed = 0;
    for (wire, protocol) in [("tcp", BandwidthTestProtocol::Tcp), ("udp", BandwidthTestProtocol::Udp)] {
        let attributes = [
            ("address", Some("192.0.2.2")),
            ("duration", Some("10s")),
            ("protocol", Some(wire)),
            ("direction", Some("both")),
            ("local-tx-speed", Some("100000")),
            ("remote-tx-speed", Some("100000")),
            ("random-data", Some("no")),
            ("user", Some("audit-bandwidth")),
            ("password", Some(password)),
        ];
        let test = timeout(Duration::from_secs(25), client.call(BANDWIDTH, &attributes));
        let observe = observe(server, version, protocol, report);
        // Separate guests/connections permit reads while the finite test holds
        // its client connection. Joining drains both paths even if one fails.
        let (test, observed) = tokio::join!(test, observe);
        let raw = test.map_err(|_| command_timeout(BANDWIDTH, 25))??;
        let sessions = observed?;
        let progress = record::<BandwidthTestProgress>(report, version, BANDWIDTH, &raw)?;
        if !progress
            .last()
            .is_some_and(|row| row.status == Some(BandwidthTestStatus::Done))
        {
            return Err(failed(BANDWIDTH, "finite owned test did not complete"));
        }
        timeout(Duration::from_secs(10), async {
            loop {
                let rows = server.call(SESSIONS, &[]).await?;
                record::<BandwidthServerSession>(report, version, SESSIONS, &rows)?;
                if rows.is_empty() {
                    break Result::Ok(());
                }
                sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| command_timeout(SESSIONS, 10))??;
        all_progress.extend(raw);
        all_sessions.extend(sessions);
        completed += 1;
        client_commands.retain(|entry| entry.command != BANDWIDTH);
        client_commands.push(evidence::<BandwidthTestProgress>(
            BANDWIDTH,
            &all_progress,
            CommandExercise::Sampled {
                rows: all_progress.len(),
            },
            completed,
        ));
        server_commands.retain(|entry| entry.command != SESSIONS);
        server_commands.push(evidence::<BandwidthServerSession>(
            SESSIONS,
            &all_sessions,
            CommandExercise::Read {
                rows: all_sessions.len(),
            },
            3 * completed,
        ));
    }
    Ok(())
}

/// Require a session owned by this fixture and actual traffic in both directions.
async fn observe(
    server: &Client,
    version: &str,
    protocol: BandwidthTestProtocol,
    report: &mut SchemaAuditReport,
) -> Result<Vec<Row>> {
    let mut captured = Vec::new();
    let mut carried_traffic = false;
    for _ in 0..8 {
        sleep(Duration::from_secs(1)).await;
        let raw = timeout(Duration::from_secs(5), server.call(SESSIONS, &[]))
            .await
            .map_err(|_| command_timeout(SESSIONS, 5))??;
        let rows = record::<BandwidthServerSession>(report, version, SESSIONS, &raw)?;
        for row in rows {
            if !owned_session(&row, protocol) {
                return Err(failed(SESSIONS, "session properties differ from the owned test"));
            }
            carried_traffic |=
                row.tx_total_average.is_some_and(|rate| rate > 0) && row.rx_total_average.is_some_and(|rate| rate > 0);
        }
        captured.extend(raw);
    }
    if captured.is_empty() || !carried_traffic {
        return Err(failed(
            SESSIONS,
            "no populated session carried traffic in both directions",
        ));
    }
    Ok(captured)
}

/// Normalize mapped addresses only for comparison, preserving the model's wire family.
fn owned_session(row: &BandwidthServerSession, protocol: BandwidthTestProtocol) -> bool {
    let address = row.client.and_then(|address| match address {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(address) => address.to_ipv4_mapped(),
    });
    row.id.is_some()
        && address == Some(Ipv4Addr::new(192, 0, 2, 1))
        && row.user.as_deref() == Some("audit-bandwidth")
        && row.protocol == Some(protocol)
        && row.direction == Some(BandwidthTestDirection::Both)
        && row.random_data == Some(false)
        && row.local_tx_speed == Some(100_000)
        && row.remote_tx_speed == Some(100_000)
}

/// Report a postcondition without exposing any response values or credentials.
fn failed(command: &str, message: &str) -> Error {
    Error::Io(io::Error::other(format!("{command}: {message}")))
}

/// Retain exact command and duration when a peer operation times out.
fn command_timeout(command: &str, seconds: u64) -> Error {
    Error::CommandTimeout {
        command: command.to_owned(),
        duration: Duration::from_secs(seconds),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ownership_accepts_both_captured_address_families() {
        let mut row = BandwidthServerSession {
            id: Some("*1".parse().unwrap()),
            client: Some("192.0.2.1".parse().unwrap()),
            user: Some("audit-bandwidth".to_owned()),
            protocol: Some(BandwidthTestProtocol::Tcp),
            direction: Some(BandwidthTestDirection::Both),
            random_data: Some(false),
            local_tx_speed: Some(100_000),
            remote_tx_speed: Some(100_000),
            ..BandwidthServerSession::default()
        };
        assert!(owned_session(&row, BandwidthTestProtocol::Tcp));
        row.client = Some("::ffff:192.0.2.1".parse().unwrap());
        assert!(owned_session(&row, BandwidthTestProtocol::Tcp));
        assert!(!owned_session(&row, BandwidthTestProtocol::Udp));
        row.client = Some("::1".parse().unwrap());
        assert!(!owned_session(&row, BandwidthTestProtocol::Tcp));
    }
}
