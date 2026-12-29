// SPDX-License-Identifier: MIT OR Apache-2.0

//! Quick capture on the owned TCP link; stream snapshots can repeat packets.

use core::num::NonZeroUsize;
use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_types::api::tool::Sniffer;
use mikrotik_types::api::tool::SnifferPacket;
use mikrotik_types::api::tool::SnifferQuickPacket;
use mikrotik_types::api::tool::SnifferQuickProtocol;
use mikrotik_types::primitives::SnifferDirection;
use tokio::time::sleep;

use super::super::CaptureProfile;
use super::super::call;
use super::super::missing;
use super::super::settings_running;
use super::super::start_capture;
use super::super::stop_capture;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Start from an empty buffer and require fresh owned packets after quick execution.
#[allow(
    clippy::too_many_arguments,
    reason = "Both peers retain separate command evidence in one shared schema report"
)]
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    password: &str,
    report: &mut SchemaAuditReport,
    client_commands: &mut Vec<CommandCoverage>,
    server_commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    start_capture(server, version, CaptureProfile::Tcp, report, server_commands).await?;
    stop_capture(server, version, report, server_commands).await?;
    let before = call(server, "/tool/sniffer/packet/print", &[]).await?;
    if !before.is_empty() {
        return Err(missing("/tool/sniffer/quick: empty initial buffer"));
    }
    let bound = NonZeroUsize::new(65536).ok_or_else(|| missing("/tool/sniffer/quick: row bound"))?;
    // Quick is configured through /set: CLI-advertised attributes are not
    // necessarily accepted by the binary API on older releases.
    let observer = Client::connect(server.config().clone()).await.map_err(Error::Client)?;
    let quick = server.sample_stream("/tool/sniffer/quick", &[], Duration::from_secs(6), bound);
    let mut traffic_report = SchemaAuditReport::default();
    let traffic = async {
        wait_for_capture(&observer).await?;
        super::traffic(client, version, password, &mut traffic_report, client_commands).await
    };
    let (quick, traffic) = tokio::join!(quick, traffic);
    report.merge(traffic_report);
    sleep(Duration::from_secs(1)).await;
    // Stop even if the stream or concurrent traffic failed, preserving the
    // guest cleanup error alongside the command that actually failed.
    let running = settings_running(server, version, report, server_commands).await?;
    stop_capture(server, version, report, server_commands).await?;
    let raw = quick.map_err(Error::Client)?;
    traffic?;
    let rows = record::<SnifferQuickPacket>(report, version, "/tool/sniffer/quick", &raw)?;
    let packets = call(server, "/tool/sniffer/packet/print", &[]).await?;
    let packets = record::<SnifferPacket>(report, version, "/tool/sniffer/packet/print", &packets)?;
    if packets.is_empty() || !valid_stream(&rows, running) || !matching_packets(&rows, &packets) {
        return Err(missing("/tool/sniffer/quick"));
    }
    // Reconcile the fresh buffer with host/protocol totals and a completed
    // TCP connection. A started capture or a SYN alone cannot pass.
    super::readback::collect(server, version, report, server_commands).await?;
    server_commands.push(evidence::<SnifferQuickPacket>(
        "/tool/sniffer/quick",
        &raw,
        CommandExercise::ProbedMutation { assertions: 4 },
        4,
    ));
    Ok(())
}

/// Confirm quick is running before sending SYN packets, using a separate API session.
async fn wait_for_capture(observer: &Client) -> Result<()> {
    for _ in 0..50 {
        let raw = call(observer, "/tool/sniffer/print", &[]).await?;
        let rows = Client::decode_rows::<Sniffer>("/tool/sniffer/print", &raw).map_err(Error::Client)?;
        if rows.len() == 1 && rows[0].running == Some(true) {
            return Ok(());
        }
        sleep(Duration::from_millis(50)).await;
    }
    Err(missing("/tool/sniffer/quick: running before owned TCP SYN"))
}

/// An empty stream requires a running capture; populated streams require both directions.
fn valid_stream(rows: &[SnifferQuickPacket], running: Option<bool>) -> bool {
    if rows.is_empty() {
        return running == Some(true);
    }
    rows.iter().all(|row| {
        row.section.is_some()
            && row.num.is_some()
            && row
                .interface
                .as_ref()
                .is_some_and(|interface| interface.as_str() == "ether2")
            && row.protocol == Some(SnifferQuickProtocol::Ipv4Tcp)
            && row.size.is_some_and(|size| size >= 60)
    }) && rows.iter().any(|row| row.direction == Some(SnifferDirection::Rx))
        && rows.iter().any(|row| row.direction == Some(SnifferDirection::Tx))
}

/// Repeated snapshot rows must describe actual packets in the fresh bounded buffer.
fn matching_packets(rows: &[SnifferQuickPacket], packets: &[SnifferPacket]) -> bool {
    rows.iter().all(|row| {
        packets.iter().any(|packet| {
            row.num == packet.num
                && row.time == packet.time
                && row.size == packet.size
                && row.src_address == packet.src_address
                && row.dst_address == packet.dst_address
                && row.direction == packet.direction
                && row.interface == packet.interface
        })
    })
}

#[cfg(test)]
mod tests {
    use mikrotik_types::Row;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        rows: Vec<Row>,
    }

    #[test]
    fn captured_quick_stream_contract_requires_rows_or_capture_state() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../../mikrotik-types/tests/fixtures/chr-sniffer-quick.json"
        ))
        .unwrap();
        let rows = Client::decode_rows::<SnifferQuickPacket>("/tool/sniffer/quick", &captures[0].rows).unwrap();
        assert!(valid_stream(&rows, Some(false)));
        assert!(valid_stream(&[], Some(true)));
        assert!(!valid_stream(&[], Some(false)));
        assert!(!valid_stream(&[], None));
        let one_direction: Vec<_> = rows
            .into_iter()
            .filter(|row| row.direction == Some(SnifferDirection::Rx))
            .collect();
        assert!(!valid_stream(&one_direction, Some(false)));
    }
    #[test]
    fn repeated_quick_snapshots_must_match_the_capture_buffer() {
        let streams: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../../mikrotik-types/tests/fixtures/chr-sniffer-quick.json"
        ))
        .unwrap();
        let buffers: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../tests/fixtures/chr-sniffer-quick-buffer.json"
        ))
        .unwrap();
        let mut rows = Client::decode_rows::<SnifferQuickPacket>("/tool/sniffer/quick", &streams[0].rows).unwrap();
        let packets = Client::decode_rows::<SnifferPacket>("/tool/sniffer/packet/print", &buffers[0].rows).unwrap();
        assert!(matching_packets(&rows, &packets));
        rows[0].num = Some(u64::MAX);
        assert!(!matching_packets(&rows, &packets));
    }
}
