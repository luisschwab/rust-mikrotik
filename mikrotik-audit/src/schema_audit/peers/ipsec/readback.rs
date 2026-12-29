// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require exact owned endpoints, mature SAs, and actual protected packet flow.

use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::ip::IpsecActivePeer;
use mikrotik_types::api::ip::IpsecInstalledSa;
use mikrotik_types::api::ip::IpsecSaState;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::primitives::IpEndpointAddress;
use mikrotik_types::primitives::IpsecPeerState;
use tokio::time::Instant;
use tokio::time::sleep;

use super::call;
use super::mismatch;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Native state at one endpoint; raw rows remain private and captures are sanitized.
pub(super) struct State {
    /// Native phase-one peers.
    pub(super) peers: Vec<IpsecActivePeer>,
    /// Native phase-two associations.
    pub(super) sas: Vec<IpsecInstalledSa>,
    /// Transport rows used for populated property comparisons.
    pub(super) raw_peers: Vec<Row>,
    /// Private association transport rows, including negotiated keys.
    raw_sas: Vec<Row>,
}

/// A control is complete only when every selected old identity has retired.
pub(super) enum Retirement {
    /// Initial establishment has no previous identities to retire.
    None,
    /// Retire the selected peer's original protected traffic associations.
    Disconnect(Vec<u32>),
    /// Require every original traffic association SPI to disappear.
    Associations(Vec<u32>),
}
impl Retirement {
    /// Preserve the control path when convergence times out.
    fn command(&self) -> &'static str {
        match self {
            Self::None => "/ip/ipsec/active-peers/print",
            Self::Disconnect(_) => "/ip/ipsec/active-peers/kill-connections",
            Self::Associations(_) => "/ip/ipsec/installed-sa/flush",
        }
    }
    /// Require the real selected traffic identities to retire.
    fn complete(&self, state: &State) -> bool {
        match self {
            Self::None => true,
            Self::Disconnect(spis) | Self::Associations(spis) => {
                spis.len() == 2
                    && state
                        .sas
                        .iter()
                        .all(|sa| sa.spi.as_ref().is_some_and(|spi| !spis.contains(&spi.as_u32())))
            }
        }
    }
}

/// Capture every intermediate reply before ownership and convergence checks.
pub(super) async fn read(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<State> {
    let raw_peers = call(client, "/ip/ipsec/active-peers/print", &[]).await?;
    let peers = record::<IpsecActivePeer>(report, version, "/ip/ipsec/active-peers/print", &raw_peers)?;
    let raw_sas = call(client, "/ip/ipsec/installed-sa/print", &[]).await?;
    let sas = record::<IpsecInstalledSa>(report, version, "/ip/ipsec/installed-sa/print", &raw_sas)?;
    Ok(State {
        peers,
        sas,
        raw_peers,
        raw_sas,
    })
}

/// Prove bidirectional mature associations on the sole documentation-subnet link.
fn established(state: &State, index: usize, require_traffic: bool) -> bool {
    let local = IpAddr::V4(Ipv4Addr::new(192, 0, 2, if index == 0 { 1 } else { 2 }));
    let remote = IpAddr::V4(Ipv4Addr::new(192, 0, 2, if index == 0 { 2 } else { 1 }));
    state.peers.len() == 1
        && state.peers[0].row_id.is_some()
        && state.peers[0].local_address == Some(local)
        && state.peers[0].remote_address == Some(remote)
        && state.peers[0]
            .state
            .as_ref()
            .is_some_and(IpsecPeerState::is_established)
        && state.peers[0].spii.is_some()
        && state.peers[0].spir.is_some()
        && state.sas.len() == 2
        && state.sas.iter().all(|sa| {
            sa.id.is_some()
                && sa.state == Some(IpsecSaState::Mature)
                && sa.esp == Some(true)
                && sa.enc_algorithm.as_deref() == Some("aes-cbc")
                && sa.auth_algorithm.as_deref() == Some("sha256")
                && sa.enc_key_size == Some(128)
                && (!require_traffic || sa.current_bytes.is_some_and(|bytes| bytes > 0))
                && sa.spi.as_ref().is_some_and(|spi| spi.as_u32() > 0)
        })
        && state.sas.iter().any(|sa| {
            sa.src_address.as_ref().map(IpEndpointAddress::address) == Some(local)
                && sa.dst_address.as_ref().map(IpEndpointAddress::address) == Some(remote)
        })
        && state.sas.iter().any(|sa| {
            sa.src_address.as_ref().map(IpEndpointAddress::address) == Some(remote)
                && sa.dst_address.as_ref().map(IpEndpointAddress::address) == Some(local)
        })
        && state.sas[0].spi != state.sas[1].spi
}

/// Poll native rows and traffic until the requested identity transition is complete.
pub(super) async fn wait(
    clients: &[Client],
    version: &str,
    report: &mut SchemaAuditReport,
    retired: Retirement,
) -> Result<Vec<State>> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let mut states = Vec::new();
        for client in clients {
            states.push(read(client, version, report).await?);
        }
        if states
            .iter()
            .enumerate()
            .all(|(index, state)| established(state, index, false))
            && retired.complete(&states[1])
        {
            let ping = call(
                &clients[0],
                "/ping",
                &[
                    ("address", Some("198.18.77.2")),
                    ("src-address", Some("198.18.77.1")),
                    ("count", Some("3")),
                    ("interval", Some("100ms")),
                ],
            )
            .await?;
            let packets = record::<PingResult>(report, version, "/ping", &ping)?;
            let flowed = packets
                .iter()
                .any(|packet| packet.time.is_some() && packet.size.is_some_and(|size| size > 0));
            states.clear();
            for client in clients {
                states.push(read(client, version, report).await?);
            }
            if flowed
                && states
                    .iter()
                    .enumerate()
                    .all(|(index, state)| established(state, index, true))
                && retired.complete(&states[1])
            {
                return Ok(states);
            }
        }
        if Instant::now() >= deadline {
            return Err(mismatch(
                retired.command(),
                "owned IPsec state or protected traffic did not converge",
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

/// Award populated-read evidence only after native ownership and traffic checks pass.
pub(super) fn credit(states: &[State], commands: &mut [Vec<CommandCoverage>; 2]) {
    for (index, state) in states.iter().enumerate() {
        commands[index].push(evidence::<IpsecActivePeer>(
            "/ip/ipsec/active-peers/print",
            &state.raw_peers,
            CommandExercise::Read {
                rows: state.peers.len(),
            },
            6,
        ));
        commands[index].push(evidence::<IpsecInstalledSa>(
            "/ip/ipsec/installed-sa/print",
            &state.raw_sas,
            CommandExercise::Read { rows: state.sas.len() },
            8,
        ));
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        command: String,
        row: Row,
    }

    fn native_state() -> State {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../mikrotik-types/tests/fixtures/chr-ipsec-runtime-rows.json"
        )))
        .unwrap();
        let raw_peers = captures
            .iter()
            .filter(|capture| capture.router_os_version == "6.49.20" && capture.command.ends_with("active-peers/print"))
            .take(1)
            .map(|capture| capture.row.clone())
            .collect::<Vec<_>>();
        let raw_sas = captures
            .iter()
            .filter(|capture| capture.router_os_version == "6.49.20" && capture.command.ends_with("installed-sa/print"))
            .take(2)
            .map(|capture| capture.row.clone())
            .collect::<Vec<_>>();
        State {
            peers: Client::decode_rows("/ip/ipsec/active-peers/print", &raw_peers).unwrap(),
            sas: Client::decode_rows("/ip/ipsec/installed-sa/print", &raw_sas).unwrap(),
            raw_peers,
            raw_sas,
        }
    }

    #[test]
    fn native_tunnel_requires_owned_endpoints_and_bidirectional_protected_traffic() {
        let mut state = native_state();
        assert!(established(&state, 0, true));
        state.sas[0].current_bytes = Some(0);
        assert!(!established(&state, 0, true));
        state = native_state();
        state.peers[0].remote_address = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        assert!(!established(&state, 0, true));
        state = native_state();
        state.sas[0].src_address = state.sas[1].src_address.clone();
        state.sas[0].dst_address = state.sas[1].dst_address.clone();
        assert!(!established(&state, 0, true));
        state = native_state();
        state.peers.clear();
        state.sas.clear();
        assert!(!established(&state, 0, true));
    }

    #[test]
    fn controls_require_the_original_spi_identities_to_retire() {
        let mut state = native_state();
        let spis = state.sas.iter().map(|sa| sa.spi.as_ref().unwrap().as_u32()).collect();
        let retirement = Retirement::Disconnect(spis);
        let original_initiator = state.peers[0].spii.clone();
        let original_responder = state.peers[0].spir.clone();
        assert!(!retirement.complete(&state));
        state.sas[0].spi = Some("0x11111111".parse().unwrap());
        assert!(!retirement.complete(&state));
        state.sas[1].spi = Some("0x22222222".parse().unwrap());
        assert!(retirement.complete(&state));
        // Native 7.23.1 preserves phase one while replacing both traffic associations.
        assert_eq!(state.peers[0].spii, original_initiator);
        assert_eq!(state.peers[0].spir, original_responder);
    }
}
