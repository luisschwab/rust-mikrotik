// SPDX-License-Identifier: MIT OR Apache-2.0

//! Selected native disconnect and flush controls with renewed protected traffic.

use mikrotik_client::Client;
use mikrotik_types::api::ip::IpsecActivePeer;
use mikrotik_types::api::ip::IpsecInstalledSa;
use mikrotik_types::primitives::IpsecSpi;

use super::call;
use super::mismatch;
use super::readback;
use super::readback::Retirement;
use super::readback::State;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::getters;

/// Retire actual negotiated identities, then require replacement SAs carrying real traffic.
pub(super) async fn exercise(
    clients: &[Client],
    version: &str,
    initial: Vec<State>,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    commands[1].push(
        getters::probe(
            &clients[1],
            "/ip/ipsec/active-peers/print",
            &initial[1].raw_peers,
            &["local-address", "remote-address", "port", "side", "state"],
        )
        .await,
    );
    let original_spis = initial[1]
        .sas
        .iter()
        .filter_map(|sa| sa.spi.as_ref().map(IpsecSpi::as_u32))
        .collect();
    let command = "/ip/ipsec/active-peers/kill-connections";
    let raw = call(&clients[1], command, &[]).await?;
    if !raw.is_empty() {
        return Err(mismatch(command, "disconnect returned unexpected data rows"));
    }
    let replacement = readback::wait(clients, version, report, Retirement::Disconnect(original_spis)).await?;
    commands[1].push(evidence::<IpsecActivePeer>(
        command,
        &raw,
        CommandExercise::ProbedMutation { assertions: 8 },
        8,
    ));

    let spis = replacement[1]
        .sas
        .iter()
        .filter_map(|sa| sa.spi.as_ref().map(IpsecSpi::as_u32))
        .collect();
    let command = "/ip/ipsec/installed-sa/flush";
    let raw = call(&clients[1], command, &[]).await?;
    if !raw.is_empty() {
        return Err(mismatch(command, "flush returned unexpected data rows"));
    }
    readback::wait(clients, version, report, Retirement::Associations(spis)).await?;
    commands[1].push(evidence::<IpsecInstalledSa>(
        command,
        &raw,
        CommandExercise::ProbedMutation { assertions: 8 },
        8,
    ));
    Ok(())
}
