// SPDX-License-Identifier: MIT OR Apache-2.0

//! Successful layer-2 diagnostics across explicitly owned CHR peers.

use core::time::Duration;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::interface::EthernetInterface;
use mikrotik_types::api::tool::MacServerPing;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::primitives::MacAddress;
use mikrotik_types::primitives::PingHost;
use tokio::time::sleep;
use tokio::time::timeout;

use super::evidence;
use super::record;
use super::topology::version as peer_version;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::DiscoveryStatus;

/// Bound each finite three-packet exchange, including startup retries.
const PROBE_DEADLINE: Duration = Duration::from_secs(15);

/// Verify successful MAC and ARP pings on the explicitly owned peer topology.
///
/// Uses the server's actual `ether2` MAC address and fixture IP `192.0.2.2`.
/// Every reply is strictly decoded and must report the exact responding MAC.
/// No measurements or addresses are retained in the returned field-name report.
///
/// # Errors
///
/// Returns configuration, guest startup, command, timeout, decoding, or
/// postcondition errors. A timeout-only sample cannot count as successful ping.
pub async fn audit_diagnostic_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    peer_version(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    audit_guest(config, &scenario).await
}

/// Run the contract on a pair whose baseline and cleanup are owned by the batch.
pub(super) async fn audit_guest(config: &ScenarioConfig, scenario: &Scenario) -> Result<SchemaAuditReport> {
    let version = peer_version(config)?;
    let guest = scenario
        .device("peer-client")
        .ok_or_else(|| Error::Io(io::Error::other("missing owned ping client")))?;
    let server = scenario
        .device("peer-server")
        .ok_or_else(|| Error::Io(io::Error::other("missing owned ping server")))?;
    let client = guest.client().await?;
    let server_client = server.client().await?;
    let mut report = SchemaAuditReport::default();
    let mut coverage = None;
    if let Err(error) = collect(&client, &server_client, version, &mut report, &mut coverage).await {
        report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.to_owned(),
            router: guest.name().to_owned(),
            message: error.to_string(),
        });
    }
    report.inventories.push(CommandInventory {
        router: guest.name().to_owned(),
        router_os_version: version.to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: coverage.into_iter().collect(),
    });
    Ok(report)
}

/// Preserve earlier field evidence if a later diagnostic fails.
async fn collect(
    client: &Client,
    server_client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    coverage: &mut Option<CommandCoverage>,
) -> Result<()> {
    for session in [client, server_client] {
        let raw = finite(session, "/tool/mac-server/ping/print", &[]).await?;
        let settings = record::<MacServerPing>(report, version, "/tool/mac-server/ping/print", &raw)?;
        if settings.len() != 1 || settings[0].enabled != Some(true) {
            return Err(Error::Io(io::Error::other(
                "/tool/mac-server/ping/print: owned peers must explicitly enable MAC ping",
            )));
        }
    }
    let command = "/interface/ethernet/print";
    let raw = finite(server_client, command, &[]).await?;
    let ethernet = record::<EthernetInterface>(report, version, command, &raw)?;
    let mac = ethernet
        .iter()
        .find(|row| row.name.as_ref().is_some_and(|name| name.as_str() == "ether2"))
        .and_then(|row| row.mac_address)
        .ok_or_else(|| {
            Error::Io(io::Error::other(
                "/interface/ethernet/print: owned server has no ether2 MAC",
            ))
        })?;
    let mac_text = mac.to_string();
    for attributes in [
        vec![
            ("address", Some(mac_text.as_str())),
            ("interface", Some("ether2")),
            ("count", Some("3")),
            ("interval", Some("100ms")),
        ],
        vec![
            ("address", Some("192.0.2.2")),
            ("arp-ping", Some("yes")),
            ("interface", Some("ether2")),
            ("count", Some("3")),
            ("interval", Some("100ms")),
        ],
    ] {
        let command = "/ping";
        let raw = timeout(PROBE_DEADLINE, async {
            loop {
                let raw = client.call(command, &attributes).await?;
                let rows = record::<PingResult>(report, version, command, &raw)?;
                if completed(&rows, mac) {
                    break Result::Ok(raw);
                }
                sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.to_owned(),
            duration: PROBE_DEADLINE,
        })??;
        if let Some(entry) = coverage {
            entry.assertions += 4;
            if let CommandExercise::Read { rows } = &mut entry.exercise {
                *rows += raw.len();
            }
            entry
                .observed_fields
                .extend(raw.iter().flat_map(|row| row.keys().cloned()));
            entry.unobserved_model_fields = entry
                .modeled_fields
                .difference(&entry.observed_fields)
                .cloned()
                .collect();
        } else {
            *coverage = Some(evidence::<PingResult>(
                command,
                &raw,
                CommandExercise::Read { rows: raw.len() },
                4,
            ));
        }
    }
    Ok(())
}

/// Require the exact responder, a reply for every sequence, and zero packet loss.
fn completed(rows: &[PingResult], mac: MacAddress) -> bool {
    rows.len() == 3
        && rows.iter().enumerate().all(|(index, row)| {
            row.host == Some(PingHost::Mac(mac))
                && row.seq == Some(index as u64)
                && row.sent == Some(index as u64 + 1)
                && row.received == row.sent
                && row.packet_loss.as_ref().is_some_and(|loss| loss.as_percent() == 0.0)
                && row.time.is_some()
        })
}

/// Keep finite configuration reads from hanging outside a diagnostic deadline.
async fn finite(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    timeout(PROBE_DEADLINE, client.call(command, attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.to_owned(),
            duration: PROBE_DEADLINE,
        })?
        .map_err(Error::Client)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_samples_require_the_owned_mac_and_all_three_responses() {
        let mac: MacAddress = "02:52:00:01:00:02".parse().unwrap();
        let mut rows = (0..3)
            .map(|seq| PingResult {
                host: Some(PingHost::Mac(mac)),
                seq: Some(seq),
                sent: Some(seq + 1),
                received: Some(seq + 1),
                packet_loss: Some("0".parse().unwrap()),
                time: Some("0ms".parse().unwrap()),
                ..PingResult::default()
            })
            .collect::<Vec<_>>();
        assert!(completed(&rows, mac));
        assert!(!completed(&rows[..2], mac));
        rows[2].received = Some(2);
        assert!(!completed(&rows, mac));
        rows[2].received = Some(3);
        rows[0].host = Some(PingHost::Mac("02:52:00:01:00:03".parse().unwrap()));
        assert!(!completed(&rows, mac));
        rows[0].host = Some(PingHost::Mac(mac));
        rows[0].packet_loss = Some("100".parse().unwrap());
        assert!(!completed(&rows, mac));
    }
}
