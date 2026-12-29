// SPDX-License-Identifier: MIT OR Apache-2.0

//! Singleton transitions compare the release's own certificate selector and counter.

use mikrotik_client::Client;
use mikrotik_types::api::ip::IpIpsecKeyQkd;
use mikrotik_types::primitives::CertificateReference;

use super::QkdTlsAudit;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::read as rows;

/// A singleton read must return precisely one strictly decoded row.
pub(super) async fn read(client: &Client, router: &str) -> Result<IpIpsecKeyQkd> {
    let (mut values, _) = rows::<IpIpsecKeyQkd>(client, "/ip/ipsec/key/qkd/print").await?;
    if values.len() != 1 {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/print",
            "QKD configuration is not a singleton",
        ));
    }
    values
        .pop()
        .ok_or_else(|| assertion(router, "/ip/ipsec/key/qkd/print", "QKD singleton disappeared"))
}

/// Verify every configured value before enabling network queries.
pub(super) async fn configure(client: &Client, router: &str, address: &str, certificate: &str) -> Result<()> {
    call(
        client,
        "/ip/ipsec/key/qkd/set",
        &[
            ("enabled", Some("no")),
            ("address", Some(address)),
            ("certificate", Some(certificate)),
            ("kme-id", Some("audit-owned-kme")),
            ("peer-sae-id", Some("audit-owned-peer-sae")),
            ("cache-size", Some("2")),
            ("key-size", Some("256")),
        ],
    )
    .await?;
    let row = read(client, router).await?;
    if row.enabled != Some(false)
        || row.address.as_deref() != Some(address)
        || row.kme_id.as_deref() != Some("audit-owned-kme")
        || row.peer_sae_id.as_deref() != Some("audit-owned-peer-sae")
        || row.cache_size != Some(2)
        || row.key_size != Some(256)
        || row.cache_state != Some(0)
        || !matches!(row.certificate, Some(CertificateReference::Named(_)))
    {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/set",
            "owned TLS configuration readback differs",
        ));
    }
    call(client, "/ip/ipsec/key/qkd/set", &[("enabled", Some("yes"))]).await?;
    Ok(())
}

/// Reset uses native default selectors and must retain the received-key counter.
pub(super) async fn reset(
    client: &Client,
    router: &str,
    baseline: &IpIpsecKeyQkd,
    defaults: &IpIpsecKeyQkd,
    audit: &mut QkdTlsAudit,
) -> Result<()> {
    let active = read(client, router).await?;
    if active.enabled != Some(true) || active.total_keys_received <= baseline.total_keys_received {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/print",
            "cached consumption did not advance the received-key counter",
        ));
    }
    call(client, "/ip/ipsec/key/qkd/reset", &[]).await?;
    let (rows, fields) = rows::<IpIpsecKeyQkd>(client, "/ip/ipsec/key/qkd/print").await?;
    let mut expected = defaults.clone();
    expected.total_keys_received = active.total_keys_received;
    if rows.as_slice() != [expected.clone()] {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/reset",
            &format!(
                "complete reset differs in {}",
                rows.first()
                    .map_or_else(|| "row count".into(), |row| differences(row, &expected))
            ),
        ));
    }
    audit.fields.insert("/ip/ipsec/key/qkd/print".into(), fields);
    Ok(())
}

/// Restore nondefault stress settings while retaining the deliberately cumulative counter.
pub(super) async fn restore(client: &Client, router: &str, baseline: &IpIpsecKeyQkd) -> Result<()> {
    call(client, "/ip/ipsec/key/qkd/reset", &[]).await?;
    let reset = read(client, router).await?;
    let mut values = Vec::new();
    for (name, value) in [
        ("address", baseline.address.clone()),
        ("kme-id", baseline.kme_id.clone()),
        ("peer-sae-id", baseline.peer_sae_id.clone()),
        ("cache-size", baseline.cache_size.map(|v| v.to_string())),
        ("key-size", baseline.key_size.map(|v| v.to_string())),
    ] {
        if let Some(value) = value {
            values.push((name, value));
        }
    }
    if let Some(CertificateReference::Named(name)) = &baseline.certificate {
        values.push(("certificate", name.to_string()));
    }
    let attrs = values
        .iter()
        .map(|(name, value)| (*name, Some(value.as_str())))
        .collect::<Vec<_>>();
    call(client, "/ip/ipsec/key/qkd/set", &attrs).await?;
    let mut expected = baseline.clone();
    expected.total_keys_received = reset.total_keys_received;
    let actual = read(client, router).await?;
    if actual != expected {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/set",
            &format!(
                "original QKD configuration differs in {}",
                differences(&actual, &expected)
            ),
        ));
    }
    Ok(())
}

/// Field-only diagnostics help identify races without exposing configuration values.
fn differences(actual: &IpIpsecKeyQkd, expected: &IpIpsecKeyQkd) -> String {
    [
        ("enabled", actual.enabled != expected.enabled),
        ("address", actual.address != expected.address),
        ("kme-id", actual.kme_id != expected.kme_id),
        ("peer-sae-id", actual.peer_sae_id != expected.peer_sae_id),
        ("cache-size", actual.cache_size != expected.cache_size),
        ("cache-state", actual.cache_state != expected.cache_state),
        ("key-size", actual.key_size != expected.key_size),
        ("certificate", actual.certificate != expected.certificate),
        (
            "total-keys-received",
            actual.total_keys_received != expected.total_keys_received,
        ),
    ]
    .into_iter()
    .filter_map(|(name, differs)| differs.then_some(name))
    .collect::<Vec<_>>()
    .join(", ")
}
