// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local static records witness root DNS resolution without an external service.

use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_types::api::ip::DnsStaticEntry;

use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Independent public names and addresses prevent a constant scalar from passing.
const RECORDS: [(&str, &str); 2] = [
    ("audit-local-resolve-first.invalid", "192.0.2.200"),
    ("audit-local-resolve-second.invalid", "192.0.2.201"),
];

/// Check `/resolve` against two positively created static DNS records.
///
/// No external DNS server or network connection is needed. Getter results must
/// match owned typed rows, and removal must preserve every preexisting record.
///
/// # Errors
/// Returns contextual API, decoding, timeout, ownership, or restoration failures.
pub async fn audit_local_resolution(guest: &MikrotikD) -> Result<BTreeSet<String>> {
    let client = guest.client().await?;
    let (before, _) = read::<DnsStaticEntry>(&client, "/ip/dns/static/print").await?;
    if before
        .iter()
        .any(|row| RECORDS.iter().any(|(name, _)| row.name.as_deref() == Some(name)))
    {
        return Err(assertion(
            guest.name(),
            "/ip/dns/static/add",
            "private DNS record already exists",
        ));
    }
    let mut owned = Vec::new();
    let exercise = exercise(&client, guest.name(), &mut owned).await;
    let cleanup = cleanup(&client, guest.name(), &owned, &before).await;
    finish(guest.name(), exercise, cleanup)
}

/// Read both owned addresses strictly before accepting either completion scalar.
async fn exercise(client: &Client, router: &str, owned: &mut Vec<String>) -> Result<BTreeSet<String>> {
    for (name, address) in RECORDS {
        let result = call(
            client,
            "/ip/dns/static/add",
            &[("name", Some(name)), ("address", Some(address))],
        )
        .await?;
        let id = result
            .completion
            .get("ret")
            .cloned()
            .ok_or_else(|| assertion(router, "/ip/dns/static/add", "owned DNS ID was not returned"))?;
        owned.push(id);
    }
    let (populated, fields) = read::<DnsStaticEntry>(client, "/ip/dns/static/print").await?;
    for ((name, address), id) in RECORDS.iter().zip(owned.iter()) {
        if !populated.iter().any(|row| {
            row.id.as_ref().is_some_and(|actual| actual.to_string() == *id)
                && row.name.as_deref() == Some(*name)
                && row.address.is_some_and(|actual| actual.to_string() == *address)
        }) {
            return Err(assertion(
                router,
                "/ip/dns/static/print",
                "owned DNS row differs from its constructor",
            ));
        }
        let result = call(client, "/resolve", &[("domain-name", Some(name))]).await?;
        if !result.rows.is_empty()
            || result.completion.len() != 1
            || result.completion.get("ret").map(String::as_str) != Some(*address)
        {
            return Err(assertion(
                router,
                "/resolve",
                "local address differs from the owned DNS record",
            ));
        }
        if read::<DnsStaticEntry>(client, "/ip/dns/static/print").await?.0 != populated {
            return Err(assertion(
                router,
                "/resolve",
                "resolution changed static DNS configuration",
            ));
        }
    }
    Ok(fields)
}

/// Delete constructor-returned IDs only, then compare the complete prior inventory.
async fn cleanup(client: &Client, router: &str, owned: &[String], before: &[DnsStaticEntry]) -> Result<()> {
    for id in owned {
        call(client, "/ip/dns/static/remove", &[("numbers", Some(id))]).await?;
    }
    if read::<DnsStaticEntry>(client, "/ip/dns/static/print").await?.0 != before {
        return Err(assertion(
            router,
            "/ip/dns/static/remove",
            "preexisting static DNS records changed",
        ));
    }
    Ok(())
}
