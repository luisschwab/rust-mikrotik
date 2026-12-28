// SPDX-License-Identifier: MIT OR Apache-2.0

//! Live proxy tables witnessed by owned loopback traffic.
mod checks;
mod config;
mod flows;
mod isolated;
mod upstream;

use std::collections::BTreeSet;

pub use isolated::SocksFaultAudit;
pub use isolated::audit_isolated_socks_faults;

use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::finish;

/// Metadata from live connection contracts; payloads and configuration values are omitted.
#[derive(Debug)]
pub struct ProxyRuntimeAudit {
    /// Strictly decoded service row fields surrounding checked listener transitions.
    pub service_fields: BTreeSet<String>,
    /// Strictly decoded HTTP proxy field names.
    pub proxy_fields: BTreeSet<String>,
    /// Strictly decoded SOCKS field names.
    pub socks_fields: BTreeSet<String>,
    /// Explicit absence or a native rejection checked against both owned connection pairs.
    pub proxy_reset: ProxyResetOutcome,
    /// Whether the SOCKS reset command was explicitly absent.
    pub socks_reset_unavailable: bool,
}

/// Checked reset outcomes never imply that a native implementation failure succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyResetOutcome {
    /// The release explicitly reports the command as unsupported.
    Unavailable,
    /// Exact native vendor traps preserve both positively owned target and peer pairs.
    NativeRejected,
}

/// Exercise live proxy getters, pair removal, and explicitly checked reset outcomes.
///
/// Only the owned host's loopback upstream is contacted. The guest's existing HTTP
/// forward is reused temporarily, and listener settings are restored after all
/// held client and upstream sockets have closed. HTTP reset vendor failures
/// require unchanged live pairs; v7 SOCKS mutations that strand flows remain
/// separate open work and are not executed on the shared guest.
///
/// # Errors
/// Returns contextual traffic, API, decoding, ownership, or cleanup failures.
pub async fn audit_proxy_runtime(guest: &MikrotikD) -> Result<ProxyRuntimeAudit> {
    let client = guest.client().await?;
    let saved = config::Saved::read(&client, guest.name()).await?;
    let exercise = async {
        saved.disable_http(&client).await?;
        let (proxy_fields, proxy_reset) = checks::proxy(guest, &client).await?;
        let (socks_fields, socks_reset_unavailable) = checks::socks(guest, &client).await?;
        Ok(ProxyRuntimeAudit {
            service_fields: saved.service_fields.clone(),
            proxy_fields,
            socks_fields,
            proxy_reset,
            socks_reset_unavailable,
        })
    }
    .await;
    let cleanup = saved.restore(&client, guest.name()).await;
    finish(guest.name(), exercise, cleanup)
}
