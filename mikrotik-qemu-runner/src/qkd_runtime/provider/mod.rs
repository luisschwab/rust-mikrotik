// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned table providers reuse the local authenticated KME without changing its legacy singleton.
mod operations;

use std::collections::BTreeSet;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::File;
use mikrotik_types::api::system::SystemKeymatProvider;
use mikrotik_types::primitives::KeymatProviderKind;

use super::QkdTlsAudit;
use super::certificates;
use super::host::Host;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;
use crate::owned_calls::read_files;

/// Reserved identity is checked absent before creating the owned provider.
const NAME: &str = "audit-owned-qkd-provider";
/// The table's strict reads preserve every preexisting provider.
const PRINT: &str = "/system/keymat-provider/print";

/// Exercise provider status, private key delivery, lookup and complete cleanup locally.
///
/// Requires one disposable guest and local OpenSSL. All existing providers,
/// certificates and uploaded files survive unchanged. No key material is returned.
///
/// # Errors
/// Returns startup, unsupported command, strict decoding, native operation,
/// ownership, private comparison or independent cleanup failures.
pub async fn audit_qkd_provider_tls(guest: &MikrotikD) -> Result<QkdTlsAudit> {
    audit_qkd_provider_tls_observed(guest, &mut |_, _| Ok(())).await
}

/// A runtime response observer must sanitize private material before persisting anything.
pub type QkdProviderObserver<'a> = dyn FnMut(&'static str, &[Row]) -> io::Result<()> + Send + 'a;

/// Exercise provider delivery while exposing strictly decoded responses to a runtime observer.
///
/// The observer receives private raw rows and must redact them before persistence.
/// No raw rows are included in the returned evidence. Observer failures trigger cleanup.
///
/// # Errors
/// Returns the same native and cleanup failures as [`audit_qkd_provider_tls`],
/// plus observer I/O failures.
pub async fn audit_qkd_provider_tls_observed(
    guest: &MikrotikD,
    observer: &mut QkdProviderObserver<'_>,
) -> Result<QkdTlsAudit> {
    let client = guest.client().await?;
    let before = read_provider(&client, observer).await?.0;
    let certs = read::<Certificate>(&client, "/certificate/print").await?.0;
    let files = read_files(&client).await?;
    if before.iter().any(|row| row.name.as_deref() == Some(NAME))
        || certs.iter().any(certificates::owned)
        || files.iter().any(certificates::owned_file)
    {
        return Err(assertion(
            guest.name(),
            PRINT,
            "owned provider identities already exist",
        ));
    }
    let host = Host::spawn(guest.management_host()).await?;
    let result = exercise(&client, guest, &host, &before, observer).await;
    let cleanup = cleanup(&client, guest.name(), &before, &certs, &files).await;
    let result = finish(guest.name(), result, cleanup);
    finish(guest.name(), result, host.close().await)
}

/// Setup remains inside cleanup even when native TLS configuration fails.
async fn exercise(
    client: &Client,
    guest: &MikrotikD,
    host: &Host,
    before: &[SystemKeymatProvider],
    observer: &mut QkdProviderObserver<'_>,
) -> Result<QkdTlsAudit> {
    let certificate_id = certificates::install(client, guest.name(), host).await?;
    let certs = read::<Certificate>(client, "/certificate/print").await?.0;
    let certificate = certs
        .iter()
        .find(|row| row.id.as_ref().is_some_and(|id| id.to_string() == certificate_id))
        .and_then(|row| row.name.as_ref())
        .ok_or_else(|| {
            assertion(
                guest.name(),
                "/certificate/print",
                "owned imported certificate has no native name",
            )
        })?;
    let address = format!("{}:{}", guest.management_host(), host.server.port);
    call(
        client,
        "/system/keymat-provider/add",
        &[
            ("name", Some(NAME)),
            ("type", Some("qkd")),
            ("disabled", Some("yes")),
            ("key-size", Some("256")),
            ("qkd-cache-size", Some("2")),
            ("qkd-address", Some(&address)),
            ("qkd-certificate", Some(certificate.as_str())),
            ("qkd-kme-id", Some("audit-owned-kme")),
            ("qkd-peer-sae-id", Some("audit-owned-peer-sae")),
        ],
    )
    .await?;
    let (rows, _) = read_provider(client, observer).await?;
    let row = owned(guest.name(), &rows)?;
    if row.row_type != Some(KeymatProviderKind::Qkd)
        || row.disabled != Some(true)
        || row.key_size != Some(256)
        || row.qkd_cache_size != Some(2)
        || row.qkd_address.as_deref() != Some(&address)
        || row.qkd_certificate.as_deref() != Some(certificate.as_str())
        || row.qkd_kme_id.as_deref() != Some("audit-owned-kme")
        || row.qkd_peer_sae_id.as_deref() != Some("audit-owned-peer-sae")
        || rows.iter().filter(|row| row.name.as_deref() != Some(NAME)).ne(before)
    {
        return Err(assertion(
            guest.name(),
            PRINT,
            "complete owned provider configuration differs",
        ));
    }
    let id = row
        .id
        .as_ref()
        .ok_or_else(|| assertion(guest.name(), PRINT, "provider has no native ID"))?
        .to_string();
    call(client, "/system/keymat-provider/enable", &[("numbers", Some(&id))]).await?;
    let (rows, fields) = read_provider(client, observer).await?;
    if owned(guest.name(), &rows)?.disabled != Some(false) {
        return Err(assertion(guest.name(), PRINT, "provider did not become enabled"));
    }
    let mut audit = operations::exercise(client, guest.name(), host, &id, observer).await?;
    audit.fields.insert(PRINT.into(), fields);
    Ok(audit)
}

/// Decode before observing; native private values never enter public evidence.
async fn read_provider(
    client: &Client,
    observer: &mut QkdProviderObserver<'_>,
) -> Result<(Vec<SystemKeymatProvider>, BTreeSet<String>)> {
    let raw = call(client, PRINT, &[]).await?.rows;
    let typed = Client::decode_rows::<SystemKeymatProvider>(PRINT, &raw)?;
    observer(PRINT, &raw)?;
    Ok((typed, raw.iter().flat_map(|row| row.keys().cloned()).collect()))
}

/// Identify exactly one reserved row without guessing a `RouterOS` ID.
fn owned<'a>(router: &str, rows: &'a [SystemKeymatProvider]) -> Result<&'a SystemKeymatProvider> {
    let mut matches = rows.iter().filter(|row| row.name.as_deref() == Some(NAME));
    let row = matches
        .next()
        .ok_or_else(|| assertion(router, PRINT, "owned provider missing"))?;
    if matches.next().is_some() {
        return Err(assertion(router, PRINT, "owned provider is ambiguous"));
    }
    Ok(row)
}

/// Remove only the newly owned provider before deleting its temporary certificates.
async fn cleanup(
    client: &Client,
    router: &str,
    before: &[SystemKeymatProvider],
    certs: &[Certificate],
    files: &[File],
) -> Result<()> {
    let providers = restore(client, router, before).await;
    let certs = certificates::cleanup(client, router, certs, files).await;
    finish(router, providers, certs)
}

/// Full typed inventory equality proves that cleanup preserved unrelated providers.
async fn restore(client: &Client, router: &str, before: &[SystemKeymatProvider]) -> Result<()> {
    let rows = read::<SystemKeymatProvider>(client, PRINT).await?.0;
    for row in rows.iter().filter(|row| row.name.as_deref() == Some(NAME)) {
        let id = row
            .id
            .as_ref()
            .ok_or_else(|| assertion(router, PRINT, "cleanup provider has no ID"))?
            .to_string();
        call(client, "/system/keymat-provider/remove", &[("numbers", Some(&id))]).await?;
    }
    if read::<SystemKeymatProvider>(client, PRINT).await?.0 != before {
        return Err(assertion(router, PRINT, "provider inventory was not restored"));
    }
    Ok(())
}
