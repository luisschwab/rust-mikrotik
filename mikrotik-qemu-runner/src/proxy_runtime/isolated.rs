// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native SOCKS faults require an owned guest restart before listener restoration.

use std::collections::BTreeSet;

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::ip::SocksConnection;

use super::ProxyResetOutcome;
use super::checks;
use super::config::Saved;
use super::flows;
use super::upstream::Upstream;
use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Evidence contains field names and checked outcomes, never flow or configuration values.
#[derive(Debug)]
pub struct SocksFaultAudit {
    /// Fields strictly decoded on positively transferred, independently owned streams.
    pub fields: BTreeSet<String>,
    /// Version-specific reset absence or exact native rejection.
    pub reset: ProxyResetOutcome,
}

/// Check native reset/remove failures on two live SOCKS streams in an isolated owned guest.
///
/// Both selectors must pass scalar getters and preserve the complete target and peer
/// inventories after each native error. The host closes all traffic, power cycles the
/// guest, checks that the runtime table is empty, and restores its original listeners.
/// This deliberately requires mutable guest ownership and cannot run on a shared guest.
///
/// # Errors
/// Returns traffic, selector, unexpected outcome, changed-state, restart, or restoration
/// failures. Cleanup failures remain alongside the original exercise failure.
pub async fn audit_isolated_socks_faults(guest: &mut MikrotikD) -> Result<SocksFaultAudit> {
    let client = guest.client().await?;
    let saved = Saved::read(&client, guest.name()).await?;
    let upstream = Upstream::start().await?;
    let mut peers = Vec::new();
    let exercise = async {
        saved.disable_http(&client).await?;
        call(
            &client,
            "/ip/socks/set",
            &[("enabled", Some("yes")), ("port", Some("80")), ("connection-idle-timeout", Some("5s"))],
        )
        .await?;
        for marker in [1, 2] {
            peers.push(flows::open(guest, &upstream, true, marker).await?);
        }
        let (before, fields) = read::<SocksConnection>(&client, "/ip/socks/connections/print").await?;
        let ids: Vec<_> = before.iter().filter_map(|row| row.id.as_ref()).map(ToString::to_string).collect();
        if before.len() != 2 || ids.len() != 2 || ids[0] == ids[1]
            || before.iter().any(|row| !row.tx.is_some_and(|value| value > 0) || !row.rx.is_some_and(|value| value > 0))
        {
            return Err(assertion(guest.name(), "/ip/socks/connections/print", "two unique positively transferred streams are required"));
        }
        let mut reset = None;
        for command in ["/ip/socks/connections/reset", "/ip/socks/connections/remove"] {
            for id in &ids {
                checks::getters(&client, "/ip/socks/connections/print", "/ip/socks/connections/get", &["src-address", "dst-address", "type"]).await?;
                let result = call(&client, command, &[("numbers", Some(id))]).await;
                let outcome = if command.ends_with("/reset")
                    && matches!(&result, Err(Error::Client(ClientError::UnsupportedCommand {command: path, ..})) if path == command)
                {
                    ProxyResetOutcome::Unavailable
                } else if checks::vendor_rejection(&result, command) {
                    ProxyResetOutcome::NativeRejected
                } else {
                    return match result {
                        Err(error) => Err(error),
                        Ok(_) => Err(assertion(guest.name(), command, "expected native fault was not observed")),
                    };
                };
                if read::<SocksConnection>(&client, "/ip/socks/connections/print").await?.0 != before {
                    return Err(assertion(guest.name(), command, "native fault changed the target or independent peer"));
                }
                if command.ends_with("/reset") {
                    if reset.is_some_and(|previous| previous != outcome) {
                        return Err(assertion(guest.name(), command, "reset outcomes differ between positively owned selectors"));
                    }
                    reset = Some(outcome);
                }
            }
        }
        Ok(SocksFaultAudit {fields, reset: reset.ok_or_else(|| assertion(guest.name(), "/ip/socks/connections/reset", "reset outcome is missing"))?})
    }.await;
    drop(peers);
    drop(client);
    let traffic_cleanup = upstream.finish().await;
    // Native faults can strand rows and hang disable. Restart before calling any listener mutation.
    let guest_cleanup = async {
        guest.power_cycle().await?;
        let client = guest.client().await?;
        if !read::<SocksConnection>(&client, "/ip/socks/connections/print")
            .await?
            .0
            .is_empty()
        {
            return Err(assertion(
                guest.name(),
                "/ip/socks/connections/print",
                "owned flows survived the guest restart",
            ));
        }
        saved.restore(&client, guest.name()).await
    }
    .await;
    let cleanup = finish(guest.name(), traffic_cleanup, guest_cleanup);
    finish(guest.name(), exercise, cleanup)
}
