// SPDX-License-Identifier: MIT OR Apache-2.0

//! CHR driver MAC no-ops are checked against complete typed virtual-port inventories.

use mikrotik_client::Client;
use mikrotik_types::api::interface::EthernetInterface;

use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Check both captured CHR MAC override/reset no-ops without touching the API port.
///
/// Requires an owned guest with `ether2`; all Ethernet rows, including the
/// management peer, must remain identical after two distinct override/reset
/// pairs. This does not claim a physical driver MAC reset transition.
///
/// # Errors
/// Returns API, decoding, ownership, changed-state, or restoration failures.
pub async fn audit_virtual_mac_noops(guest: &MikrotikD) -> Result<()> {
    let client = guest.client().await?;
    let (before, _) = read::<EthernetInterface>(&client, "/interface/ethernet/print").await?;
    let target = before
        .iter()
        .find(|row| row.name.as_ref().is_some_and(|name| name.as_str() == "ether2"))
        .ok_or_else(|| {
            assertion(
                guest.name(),
                "/interface/ethernet/print",
                "owned virtual MAC target is absent",
            )
        })?;
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| {
            assertion(
                guest.name(),
                "/interface/ethernet/print",
                "owned virtual MAC target has no ID",
            )
        })?
        .to_string();
    let original = target
        .mac_address
        .ok_or_else(|| assertion(guest.name(), "/interface/ethernet/print", "owned virtual MAC is absent"))?
        .to_string();
    if !before
        .iter()
        .any(|row| row.name.as_ref().is_some_and(|name| name.as_str() == "ether1"))
    {
        return Err(assertion(
            guest.name(),
            "/interface/ethernet/print",
            "independent management peer is absent",
        ));
    }
    let exercise = exercise(&client, guest.name(), &id, &original, &before).await;
    let cleanup = async {
        if read::<EthernetInterface>(&client, "/interface/ethernet/print").await?.0 != before {
            call(
                &client,
                "/interface/ethernet/set",
                &[("numbers", Some(&id)), ("mac-address", Some(&original))],
            )
            .await?;
        }
        if read::<EthernetInterface>(&client, "/interface/ethernet/print").await?.0 != before {
            return Err(assertion(
                guest.name(),
                "/interface/ethernet/set",
                "owned MAC restoration failed",
            ));
        }
        Ok(())
    }
    .await;
    finish(guest.name(), exercise, cleanup)
}

/// Both requests must leave all typed ports intact and return empty reset completions.
async fn exercise(client: &Client, router: &str, id: &str, original: &str, before: &[EthernetInterface]) -> Result<()> {
    for marker in ["02:00:00:00:00:61", "02:00:00:00:00:62"] {
        if marker.eq_ignore_ascii_case(original) {
            return Err(assertion(
                router,
                "/interface/ethernet/set",
                "owned MAC collides with an override marker",
            ));
        }
        call(
            client,
            "/interface/ethernet/set",
            &[("numbers", Some(id)), ("mac-address", Some(marker))],
        )
        .await?;
        if read::<EthernetInterface>(client, "/interface/ethernet/print").await?.0 != before {
            return Err(assertion(
                router,
                "/interface/ethernet/set",
                "captured virtual driver no-op behavior changed",
            ));
        }
        let result = call(
            client,
            "/interface/ethernet/reset-mac-address",
            &[("numbers", Some(id))],
        )
        .await?;
        if !result.rows.is_empty()
            || !result.completion.is_empty()
            || read::<EthernetInterface>(client, "/interface/ethernet/print").await?.0 != before
        {
            return Err(assertion(
                router,
                "/interface/ethernet/reset-mac-address",
                "virtual driver reset changed its target or management peer",
            ));
        }
    }
    Ok(())
}
