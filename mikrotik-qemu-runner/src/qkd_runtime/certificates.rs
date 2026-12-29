// SPDX-License-Identifier: MIT OR Apache-2.0

//! Import only reserved fixture files and identify certificates by native row IDs.

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::service::Certificate;
use mikrotik_types::api::service::CertificateImportResult;
use mikrotik_types::api::service::File;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::primitives::PacketLossPercentage;

use super::host::Host;
use crate::Error;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::call_binary;
use crate::owned_calls::read;
use crate::owned_calls::read_files;

/// Collision checks precede any fixture mutation.
pub(super) fn owned(row: &Certificate) -> bool {
    matches!(
        row.common_name.as_deref(),
        Some("audit-owned-qkd-ca" | "audit-owned-sae")
    )
}

/// Reserved upload names are established absent before setup.
pub(super) fn owned_file(row: &File) -> bool {
    matches!(
        row.name.as_deref(),
        Some("audit-owned-qkd-ca.pem.txt" | "audit-owned-qkd-sae.pem.txt" | "audit-owned-qkd-sae.key.txt")
    )
}

/// Actual import summaries and final private-key presence prove usable identities.
pub(super) async fn install(client: &Client, router: &str, host: &Host) -> Result<String> {
    for (name, certificates, private_keys) in [("ca.pem", 1, 0), ("sae.pem", 1, 0), ("sae.key", 0, 1)] {
        import(client, router, name, &host.pem(name)?, certificates, private_keys).await?;
    }
    let (rows, _) = read::<Certificate>(client, "/certificate/print").await?;
    let ca = unique(router, &rows, "audit-owned-qkd-ca")?;
    let sae = unique(router, &rows, "audit-owned-sae")?;
    let ca_id = ca
        .id
        .as_ref()
        .ok_or_else(|| assertion(router, "/certificate/print", "owned CA has no ID"))?
        .to_string();
    let sae_id = sae
        .id
        .as_ref()
        .ok_or_else(|| assertion(router, "/certificate/print", "owned SAE has no ID"))?
        .to_string();
    if sae.private_key != Some(true) {
        return Err(assertion(
            router,
            "/certificate/import",
            "owned SAE has no imported private key",
        ));
    }
    call(
        client,
        "/certificate/set",
        &[("numbers", Some(&ca_id)), ("trusted", Some("yes"))],
    )
    .await?;
    let (rows, _) = read::<Certificate>(client, "/certificate/print").await?;
    if unique(router, &rows, "audit-owned-qkd-ca")?.trusted != Some(true) {
        return Err(assertion(router, "/certificate/set", "owned CA trust readback differs"));
    }
    Ok(sae_id)
}

/// Names plus actual IDs avoid assuming imported certificate ordering.
fn unique<'a>(router: &str, rows: &'a [Certificate], name: &str) -> Result<&'a Certificate> {
    let mut matched = rows.iter().filter(|row| row.common_name.as_deref() == Some(name));
    let value = matched
        .next()
        .ok_or_else(|| assertion(router, "/certificate/print", "owned certificate missing"))?;
    if matched.next().is_some() {
        return Err(assertion(
            router,
            "/certificate/print",
            "owned certificate name is ambiguous",
        ));
    }
    Ok(value)
}

/// A checked echo barrier exposes filesystem flush completion on slower releases.
pub(super) async fn barrier(client: &Client, router: &str, count: u32) -> Result<()> {
    let count_text = count.to_string();
    let raw = call(
        client,
        "/ping",
        &[
            ("address", Some("127.0.0.1")),
            ("count", Some(&count_text)),
            ("interval", Some("1s")),
        ],
    )
    .await?;
    let rows = Client::decode_rows::<PingResult>("/ping", &raw.rows)?;
    if !rows.iter().any(|row| {
        row.sent == Some(u64::from(count))
            && row.received == Some(u64::from(count))
            && row.packet_loss.as_ref().map(PacketLossPercentage::as_percent) == Some(0.0)
    }) {
        return Err(assertion(
            router,
            "/ping",
            "owned local echo barrier did not complete without loss",
        ));
    }
    Ok(())
}

/// Import may consume its file; cleanup always uses a fresh inventory.
async fn import(
    client: &Client,
    router: &str,
    name: &str,
    pem: &str,
    certificates: u32,
    private_keys: u32,
) -> Result<()> {
    let stem = format!("audit-owned-qkd-{name}");
    let filename = format!("{stem}.txt");
    match call(
        client,
        "/file/add",
        &[("name", Some(&filename)), ("type", Some("file"))],
    )
    .await
    {
        Ok(_) => {}
        Err(Error::Client(ClientError::UnsupportedCommand { command, .. })) if command == "/file/add" => {
            call_binary(client, "/file/print", &[("file", Some(stem.as_bytes()))]).await?;
        }
        Err(error) => return Err(error),
    }
    let files = read_files(client).await?;
    let mut matched = files.iter().filter(|row| row.name.as_deref() == Some(&filename));
    let file = matched
        .next()
        .ok_or_else(|| assertion(router, "/file/print", "owned PEM upload missing"))?;
    if matched.next().is_some() {
        return Err(assertion(router, "/file/print", "owned PEM upload ambiguous"));
    }
    let id = file
        .id
        .as_ref()
        .ok_or_else(|| assertion(router, "/file/print", "owned PEM file has no ID"))?
        .to_string();
    call(client, "/file/set", &[("numbers", Some(&id)), ("contents", Some(pem))]).await?;
    let value = call(
        client,
        "/file/get",
        &[("number", Some(&id)), ("value-name", Some("contents"))],
    )
    .await?;
    if !value.rows.is_empty() || value.completion.get("ret").map(String::as_str) != Some(pem) {
        return Err(assertion(router, "/file/get", "private PEM readback differs"));
    }
    barrier(client, router, 6).await?;
    let raw = call(
        client,
        "/certificate/import",
        &[("file-name", Some(&id)), ("passphrase", Some(""))],
    )
    .await?;
    let rows = Client::decode_rows::<CertificateImportResult>("/certificate/import", &raw.rows)?;
    if rows.len() != 1
        || rows[0].certificates_imported != Some(certificates)
        || rows[0].private_keys_imported != Some(private_keys)
        || rows[0].decryption_failures != Some(0)
        || rows[0].keys_with_no_certificate != Some(0)
        || rows[0].files_imported != Some(private_keys)
    {
        return Err(assertion(
            router,
            "/certificate/import",
            "owned certificate/key import counts differ",
        ));
    }
    remove_files(client, router).await
}

/// Remove only collision-checked reserved uploads by their freshly read native IDs.
async fn remove_files(client: &Client, router: &str) -> Result<()> {
    let files = read_files(client).await?;
    for file in files.iter().filter(|row| owned_file(row)) {
        let id = file
            .id
            .as_ref()
            .ok_or_else(|| assertion(router, "/file/remove", "owned upload has no ID"))?
            .to_string();
        call(client, "/file/remove", &[("numbers", Some(&id))]).await?;
    }
    Ok(())
}

/// Preserve original IDs and immutable certificate metadata; remaining expiry time advances.
pub(super) async fn cleanup(client: &Client, router: &str, before: &[Certificate], files: &[File]) -> Result<()> {
    let (rows, _) = read::<Certificate>(client, "/certificate/print").await?;
    // Remove the SAE first because it refers to the owned CA.
    for name in ["audit-owned-sae", "audit-owned-qkd-ca"] {
        for row in rows.iter().filter(|row| row.common_name.as_deref() == Some(name)) {
            if before.iter().any(|original| original.id == row.id) {
                return Err(assertion(
                    router,
                    "/certificate/remove",
                    "owned certificate overlaps original inventory",
                ));
            }
            let id = row
                .id
                .as_ref()
                .ok_or_else(|| assertion(router, "/certificate/remove", "owned certificate has no ID"))?
                .to_string();
            call(client, "/certificate/remove", &[("numbers", Some(&id))]).await?;
        }
    }
    remove_files(client, router).await?;
    let (mut after, _) = read::<Certificate>(client, "/certificate/print").await?;
    let mut expected = before.to_vec();
    for row in after.iter_mut().chain(expected.iter_mut()) {
        row.expires_after = None;
    }
    if after != expected || read_files(client).await? != files {
        return Err(assertion(
            router,
            "/certificate/remove",
            "original certificate/file inventory was not preserved",
        ));
    }
    Ok(())
}
