// SPDX-License-Identifier: MIT OR Apache-2.0

//! Finite local echo checks do not need another router or external network.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::primitives::PacketLossPercentage;

use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;

/// Independently checked root and alias metadata; absent aliases retain explicit evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackPingAudit {
    /// Observed field names from each available strictly decoded endpoint.
    pub fields: BTreeMap<String, BTreeSet<String>>,
    /// This exact guest explicitly rejected `/tool/ping`.
    pub alias_unavailable: bool,
}

/// Verify finite local echoes for two packet counts on the root and supported alias.
///
/// # Errors
/// Returns command, timeout, decoding, or echo postcondition failures. Only
/// explicit alias absence is accepted as an unavailable command.
pub async fn audit_loopback_ping(guest: &MikrotikD) -> Result<LoopbackPingAudit> {
    let client = guest.client().await?;
    let mut audit = LoopbackPingAudit {
        fields: BTreeMap::new(),
        alias_unavailable: false,
    };
    for command in ["/ping", "/tool/ping"] {
        match exercise(&client, guest.name(), command).await {
            Ok(fields) => {
                audit.fields.insert(command.into(), fields);
            }
            Err(Error::Client(ClientError::UnsupportedCommand { command: path, .. })) if path == "/tool/ping" => {
                audit.alias_unavailable = true;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(audit)
}

/// Distinct counts witness bounded iteration; every row must be a successful local reply.
async fn exercise(client: &Client, router: &str, command: &'static str) -> Result<BTreeSet<String>> {
    let mut fields = BTreeSet::new();
    for count in ["2", "3"] {
        let result = call(
            client,
            command,
            &[
                ("address", Some("127.0.0.1")),
                ("count", Some(count)),
                ("interval", Some("100ms")),
            ],
        )
        .await?;
        let typed = Client::decode_rows::<PingResult>(command, &result.rows)?;
        if typed.len() != if count == "2" { 2 } else { 3 } || !result.completion.is_empty() {
            return Err(assertion(router, command, "finite ping count or completion differs"));
        }
        for (index, row) in typed.iter().enumerate() {
            if row.host.as_ref().map(ToString::to_string).as_deref() != Some("127.0.0.1")
                || row.seq != Some(index as u64)
                || row.sent != Some(index as u64 + 1)
                || row.received != row.sent
                || row.packet_loss.as_ref().map(PacketLossPercentage::as_percent) != Some(0.0)
                || row.time.is_none()
                || row.ttl.is_none()
                || row.size != Some(56)
                || row.status.is_some()
            {
                return Err(assertion(router, command, "local echo or packet accounting differs"));
            }
        }
        fields.extend(result.rows.iter().flat_map(|row| row.keys().cloned()));
    }
    Ok(fields)
}
