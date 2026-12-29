// SPDX-License-Identifier: MIT OR Apache-2.0

//! Successful QKD commands against a private, locally owned TLS key-management entity.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_types::api::ip::IpIpsecKeyQkd;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::File;

use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;
use crate::owned_calls::read_files;

mod certificates;
mod host;
mod kme;
mod operations;
mod provider;
mod settings;
use host::Host;
pub use provider::QkdProviderObserver;
pub use provider::audit_qkd_provider_tls;
pub use provider::audit_qkd_provider_tls_observed;

/// Public evidence contains command paths and field names, never key material.
#[derive(Debug, Default)]
pub struct QkdTlsAudit {
    /// Strict response fields, indexed by the exact API command.
    pub fields: BTreeMap<String, BTreeSet<String>>,
    /// Temporary busy responses retried after checking the owned configuration.
    pub pending_queries: usize,
    /// Independently attempted provider operations that did not satisfy their contracts.
    pub endpoint_failures: Vec<QkdCommandFailure>,
}

/// An endpoint-local failure never prevents the other owned provider contracts.
#[derive(Debug)]
pub struct QkdCommandFailure {
    /// Exact binary API operation attempted.
    pub command: &'static str,
    /// Structured native or private assertion failure with redacted values.
    pub error: Error,
}

/// Exercise status, bulk delivery, cached consumption, lookup, and cumulative reset.
///
/// The guest must have QKD disabled and an empty cache. Configuration and original
/// certificate/file inventories are preserved; the cumulative key counter advances.
/// Requires local OpenSSL, with no external KME.
///
/// # Errors
/// Returns finite host-tool, API, strict decoding, ownership, assertion, and cleanup
/// failures. Exercise and cleanup failures are retained independently.
pub async fn audit_qkd_tls(guest: &MikrotikD) -> Result<QkdTlsAudit> {
    let client = guest.client().await?;
    let baseline = settings::read(&client, guest.name()).await?;
    let certificates = read::<Certificate>(&client, "/certificate/print").await?.0;
    let files = read_files(&client).await?;
    if baseline.enabled != Some(false)
        || baseline.cache_state != Some(0)
        || baseline.total_keys_received.is_none()
        || certificates.iter().any(certificates::owned)
        || files.iter().any(certificates::owned_file)
    {
        return Err(assertion(
            guest.name(),
            "/ip/ipsec/key/qkd/print",
            "QKD fixture preconditions or reserved names differ",
        ));
    }
    let host = Host::spawn(guest.management_host()).await?;
    let exercise = exercise(&client, guest, &host, &baseline).await;
    let cleanup = cleanup(&client, guest.name(), &baseline, &certificates, &files).await;
    let result = finish(guest.name(), exercise, cleanup);
    finish(guest.name(), result, host.close().await)
}

/// Setup remains inside the cleanup scope so failed imports cannot leak owned rows.
async fn exercise(client: &Client, guest: &MikrotikD, host: &Host, baseline: &IpIpsecKeyQkd) -> Result<QkdTlsAudit> {
    call(client, "/ip/ipsec/key/qkd/reset", &[]).await?;
    let defaults = settings::read(client, guest.name()).await?;
    if defaults.enabled != Some(false)
        || defaults.cache_state != Some(0)
        || defaults.total_keys_received != baseline.total_keys_received
    {
        return Err(assertion(
            guest.name(),
            "/ip/ipsec/key/qkd/reset",
            "initial reset changed the cumulative counter",
        ));
    }
    let certificate = certificates::install(client, guest.name(), host).await?;
    settings::configure(
        client,
        guest.name(),
        &format!("{}:{}", guest.management_host(), host.server.port),
        &certificate,
    )
    .await?;
    let mut audit = operations::exercise(client, guest.name(), host).await?;
    settings::reset(client, guest.name(), baseline, &defaults, &mut audit).await?;
    Ok(audit)
}

/// Always disable and restore before removing the identities used by the TLS client.
async fn cleanup(
    client: &Client,
    router: &str,
    baseline: &IpIpsecKeyQkd,
    before: &[Certificate],
    files: &[File],
) -> Result<()> {
    let settings = settings::restore(client, router, baseline).await;
    let certificates = certificates::cleanup(client, router, before, files).await;
    finish(router, settings, certificates)
}
