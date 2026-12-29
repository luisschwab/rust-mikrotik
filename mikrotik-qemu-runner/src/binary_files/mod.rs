// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned binary file lifecycle and typed chunk regression checks.
mod copy;
use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::service::File;
use mikrotik_types::api::service::FileReadChunk;
use mikrotik_types::primitives::RouterOsByteSize;
use mikrotik_types::primitives::SensitiveBytes;
use tokio::time::sleep;
use tokio::time::timeout;

use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call_binary as call;
use crate::owned_calls::finish;

/// Private file basename; only a newly created file with this name is changed.
const BASENAME: &str = "audit-binary-contract";
/// The `.txt` suffix also matches the legacy `/file/print file=` creation path.
const FILENAME: &str = "audit-binary-contract.txt";
/// Non-UTF-8, NUL, and newline bytes expose transport truncation and conversion defects.
const PAYLOAD: &[u8] = &[0, 255, 254, 65, 10, 255, 90];
/// Every operation is finite, including typed readbacks and cleanup.
const DEADLINE: Duration = Duration::from_secs(10);

/// Native outcome of the private file-copy contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFileCopyOutcome {
    /// Nonempty and empty copies preserved bytes, independent IDs and original files.
    Verified,
    /// The owned guest explicitly rejected the exact binary API copy command.
    Unsupported,
}

/// Results of checked binary creation, mutation, getter, typed print, and cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryFileAudit {
    /// This guest explicitly rejected `/file/add`; legacy print created the file instead.
    pub add_unavailable: bool,
    /// This guest explicitly rejected `/file/read`; the getter still preserved the bytes.
    pub read_unavailable: bool,
    /// This guest explicitly rejected reset on the positively owned file.
    pub reset_unavailable: bool,
    /// Native copying either preserves both byte payloads or is explicitly unsupported.
    pub copy: BinaryFileCopyOutcome,
    /// Field names actually present in strictly decoded owned file prints.
    pub file_fields: BTreeSet<String>,
    /// Field names actually present in strictly decoded chunks.
    pub chunk_fields: BTreeSet<String>,
}

/// Exercise arbitrary file bytes on a disposable CHR without retaining contents in evidence.
///
/// Verifies byte-for-byte getter, typed print and available chunk responses, explicit
/// empty replacement, deletion, and preservation of all preexisting files. An exact
/// name collision fails before mutation. Cleanup runs even when a readback fails.
///
/// # Errors
/// Returns contextual API, decoding, timeout, or postcondition errors. Independent
/// exercise and cleanup failures are both retained.
pub async fn audit_binary_files(guest: &MikrotikD) -> Result<BinaryFileAudit> {
    let client = guest.client().await?;
    let before = files(&client).await?;
    if before.iter().any(|file| file.name.as_deref() == Some(FILENAME)) {
        return Err(assertion(guest.name(), "/file/add", "private file already exists"));
    }
    let added = call(
        &client,
        "/file/add",
        &[("name", Some(FILENAME.as_bytes())), ("type", Some(b"file"))],
    )
    .await;
    let add_unavailable = match added {
        Ok(_) => false,
        Err(Error::Client(ClientError::UnsupportedCommand { command, .. })) if command == "/file/add" => {
            call(&client, "/file/print", &[("file", Some(BASENAME.as_bytes()))]).await?;
            true
        }
        Err(error) => return Err(error),
    };
    let mut audit = BinaryFileAudit {
        add_unavailable,
        read_unavailable: false,
        reset_unavailable: false,
        copy: BinaryFileCopyOutcome::Verified,
        file_fields: BTreeSet::new(),
        chunk_fields: BTreeSet::new(),
    };
    let exercise = async {
        // Legacy print-to-file creation can finish after the command's !done.
        timeout(DEADLINE, async {
            loop {
                if files(&client)
                    .await?
                    .iter()
                    .any(|file| file.name.as_deref() == Some(FILENAME))
                {
                    return Ok::<_, Error>(());
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| assertion(guest.name(), "/file/print", "owned file creation did not complete"))??;
        exercise(guest, &client, &mut audit).await
    }
    .await;
    let cleanup = cleanup(guest, &client, &before).await;
    finish(guest.name(), exercise, cleanup).map(|()| audit)
}

/// Verify both the binary payload and an explicit empty replacement.
async fn exercise(guest: &MikrotikD, client: &Client, audit: &mut BinaryFileAudit) -> Result<()> {
    for payload in [PAYLOAD, b"".as_slice()] {
        let result = call(
            client,
            "/file/set",
            &[("numbers", Some(FILENAME.as_bytes())), ("contents", Some(payload))],
        )
        .await?;
        if !result.rows.is_empty() || !result.completion.is_empty() {
            return Err(assertion(guest.name(), "/file/set", "unexpected mutation response"));
        }
        let result = call(
            client,
            "/file/get",
            &[("number", Some(FILENAME.as_bytes())), ("value-name", Some(b"contents"))],
        )
        .await?;
        let empty_omission = payload.is_empty() && result.rows.is_empty() && result.completion.is_empty();
        if !empty_omission
            && (!result.rows.is_empty()
                || result.completion.len() != 1
                || result.completion.get("ret") != Some(payload))
        {
            return Err(assertion(
                guest.name(),
                "/file/get",
                "binary scalar does not match written contents",
            ));
        }
        if !payload.is_empty() {
            reset(guest, client, audit, payload).await?;
        }
        let printed = call(client, "/file/print", &[]).await?;
        let rows = Client::decode_binary_rows::<File>("/file/print", &printed.rows)?;
        audit.file_fields.extend(
            printed
                .rows
                .iter()
                .flat_map(|row| row.attributes().map(|(field, _)| field.to_owned())),
        );
        let owned = rows
            .iter()
            .find(|file| file.name.as_deref() == Some(FILENAME))
            .ok_or_else(|| assertion(guest.name(), "/file/print", "owned file is missing"))?;
        let omitted_empty =
            empty_omission && owned.contents.is_none() && owned.size.map(RouterOsByteSize::bytes) == Some(0);
        if !omitted_empty && owned.contents.as_ref().map(SensitiveBytes::expose_secret) != Some(payload) {
            return Err(assertion(
                guest.name(),
                "/file/print",
                "typed contents do not match written bytes",
            ));
        }
        copy::collect(guest, client, audit, payload).await?;
        if payload.is_empty() {
            continue;
        }
        chunks(guest, client, audit).await?;
    }
    Ok(())
}

/// An accepted reset must preserve nonempty bytes and the complete typed peer inventory.
async fn reset(guest: &MikrotikD, client: &Client, audit: &mut BinaryFileAudit, payload: &[u8]) -> Result<()> {
    let before = files(client).await?;
    if before
        .iter()
        .filter(|file| file.name.as_deref() == Some(FILENAME))
        .count()
        != 1
    {
        return Err(assertion(
            guest.name(),
            "/file/print",
            "reset target is absent or duplicated",
        ));
    }
    match call(client, "/file/reset", &[("numbers", Some(FILENAME.as_bytes()))]).await {
        Err(Error::Client(ClientError::UnsupportedCommand { command, .. })) if command == "/file/reset" => {
            audit.reset_unavailable = true;
            return Ok(());
        }
        Err(error) => return Err(error),
        Ok(result) if !result.rows.is_empty() || !result.completion.is_empty() => {
            return Err(assertion(guest.name(), "/file/reset", "unexpected reset response"));
        }
        Ok(_) => {}
    }
    let result = call(
        client,
        "/file/get",
        &[("number", Some(FILENAME.as_bytes())), ("value-name", Some(b"contents"))],
    )
    .await?;
    if !result.rows.is_empty() || result.completion.len() != 1 || result.completion.get("ret") != Some(payload) {
        return Err(assertion(
            guest.name(),
            "/file/reset",
            "accepted reset changed nonempty binary contents",
        ));
    }
    if files(client).await? != before {
        return Err(assertion(
            guest.name(),
            "/file/reset",
            "accepted reset changed the complete typed file inventory",
        ));
    }
    Ok(())
}

/// Delete the owned file and compare the complete typed file inventory.
async fn cleanup(guest: &MikrotikD, client: &Client, before: &[File]) -> Result<()> {
    call(client, "/file/remove", &[("numbers", Some(FILENAME.as_bytes()))]).await?;
    if files(client).await? != before {
        return Err(assertion(
            guest.name(),
            "/file/remove",
            "owned cleanup changed the preexisting file inventory",
        ));
    }
    Ok(())
}

/// Strict typed binary printing retains contents rather than losing non-UTF-8 values.
async fn files(client: &Client) -> Result<Vec<File>> {
    let result = call(client, "/file/print", &[]).await?;
    Ok(Client::decode_binary_rows("/file/print", &result.rows)?)
}

/// Distinct offsets, requested sizes, and EOF truncation prove argument behavior.
async fn chunks(guest: &MikrotikD, client: &Client, audit: &mut BinaryFileAudit) -> Result<()> {
    for (offset, size, expected) in [
        ("0", "7", PAYLOAD),
        ("1", "3", &PAYLOAD[1..4]),
        ("6", "4", &PAYLOAD[6..]),
    ] {
        match call(
            client,
            "/file/read",
            &[
                ("file", Some(FILENAME.as_bytes())),
                ("offset", Some(offset.as_bytes())),
                ("chunk-size", Some(size.as_bytes())),
            ],
        )
        .await
        {
            Ok(result) => {
                audit.chunk_fields.extend(
                    result
                        .rows
                        .iter()
                        .flat_map(|row| row.attributes().map(|(field, _)| field.to_owned())),
                );
                let rows = Client::decode_binary_rows::<FileReadChunk>("/file/read", &result.rows)?;
                if rows.len() != 1
                    || rows[0].data.as_ref().map(SensitiveBytes::expose_secret) != Some(expected)
                    || !result.completion.is_empty()
                {
                    return Err(assertion(
                        guest.name(),
                        "/file/read",
                        "typed chunk does not match written bytes",
                    ));
                }
            }
            Err(Error::Client(ClientError::UnsupportedCommand { command, .. })) if command == "/file/read" => {
                audit.read_unavailable = true;
            }
            Err(error) => return Err(error),
        }
        if audit.read_unavailable {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_router::Exchange;
    use crate::test_router::Router;

    #[tokio::test]
    async fn file_inventory_retains_exact_bytes_but_never_displays_contents() {
        let router = Router::start(vec![Exchange::binary_row(
            "/file/print",
            &[b"=.id=*1", b"=name=test.txt", b"=size=9", b"=contents=secret\xff\0\n"],
        )])
        .await;
        let rows = files(&router.client().await).await.unwrap();
        assert_eq!(rows[0].contents.as_ref().unwrap().expose_secret(), b"secret\xff\0\n");
        assert!(!format!("{rows:?}").contains("secret"));
        assert_eq!(router.requests().await.len(), 1);
    }
}
