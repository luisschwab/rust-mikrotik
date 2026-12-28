// SPDX-License-Identifier: MIT OR Apache-2.0

//! Copy only a positively owned file and preserve byte identity and independent files.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::service::File;
use mikrotik_types::primitives::RouterOsByteSize;
use mikrotik_types::primitives::SensitiveBytes;
use tokio::time::sleep;
use tokio::time::timeout;

use super::BinaryFileAudit;
use super::BinaryFileCopyOutcome;
use super::DEADLINE;
use super::FILENAME;
use super::assertion;
use super::call;
use super::files;
use crate::Error;
use crate::MikrotikD;
use crate::Result;

/// This destination must be absent before the native constructor runs.
const DESTINATION: &str = "audit-binary-copy.txt";

/// Verify independent native IDs, exact payload including empty bytes, and complete restoration.
pub(super) async fn collect(
    guest: &MikrotikD,
    client: &Client,
    audit: &mut BinaryFileAudit,
    payload: &[u8],
) -> Result<()> {
    let before = ready(guest, client, payload).await?;
    if before.iter().any(|file| file.name.as_deref() == Some(DESTINATION)) {
        return Err(assertion(
            guest.name(),
            "/file/copy",
            "private destination already exists",
        ));
    }
    let mut selected = before.iter().filter(|file| file.name.as_deref() == Some(FILENAME));
    let source = selected
        .next()
        .filter(|file| file.id.is_some())
        .ok_or_else(|| assertion(guest.name(), "/file/copy", "owned source ID is missing"))?;
    if selected.next().is_some() || !same_bytes(source, payload) {
        return Err(assertion(
            guest.name(),
            "/file/copy",
            "source is ambiguous or has unexpected bytes",
        ));
    }
    let id = source
        .id
        .as_ref()
        .ok_or_else(|| assertion(guest.name(), "/file/copy", "owned source ID is missing"))?;
    let copied = call(
        client,
        "/file/copy",
        &[
            ("number", Some(id.as_str().as_bytes())),
            ("name", Some(DESTINATION.as_bytes())),
        ],
    )
    .await;
    let result = match copied {
        Err(Error::Client(ClientError::UnsupportedCommand { command, .. })) if command == "/file/copy" => {
            if files(client).await? != before {
                return Err(assertion(
                    guest.name(),
                    "/file/copy",
                    "rejected copy changed file inventory",
                ));
            }
            audit.copy = BinaryFileCopyOutcome::Unsupported;
            return Ok(());
        }
        Err(error) => Err(error),
        Ok(response) => {
            if response.rows.is_empty() {
                verify(guest, client, &before, source, payload).await
            } else {
                Err(assertion(guest.name(), "/file/copy", "unexpected copy response rows"))
            }
        }
    };
    // A native constructor can create its destination before a later check fails.
    let restored = restore(guest, client, &before).await;
    match (result, restored) {
        (Err(first), Err(second)) => Err(Error::FixtureFailures {
            router: guest.name().to_owned(),
            failures: vec![first, second],
        }),
        (Err(error), _) | (_, Err(error)) => Err(error),
        _ => Ok(()),
    }
}

/// Require matching native contents and size instead of assuming immediate metadata visibility.
async fn ready(guest: &MikrotikD, client: &Client, payload: &[u8]) -> Result<Vec<File>> {
    let mut last_size = None;
    let mut last_length = None;
    timeout(DEADLINE, async {
        loop {
            let rows = files(client).await?;
            let mut selected = rows.iter().filter(|file| file.name.as_deref() == Some(FILENAME));
            let source = selected
                .next()
                .ok_or_else(|| assertion(guest.name(), "/file/copy", "owned source missing"))?;
            if selected.next().is_some() || source.id.is_none() {
                return Err(assertion(
                    guest.name(),
                    "/file/copy",
                    "source is ambiguous or has no native ID",
                ));
            }
            last_size = source.size.map(RouterOsByteSize::bytes);
            last_length = source.contents.as_ref().map(|contents| contents.expose_secret().len());
            if same_bytes(source, payload) {
                return Ok(rows);
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| {
        // Only lengths of this fixed public fixture are diagnostic; no file bytes are retained.
        assertion(
            guest.name(),
            "/file/copy",
            &format!(
                "public fixture source metadata did not converge: expected {} bytes, size {last_size:?}, contents length {last_length:?}",
                payload.len()
            ),
        )
    })?
}

/// Typed printed bytes and the independent scalar getter must both match.
async fn verify(guest: &MikrotikD, client: &Client, before: &[File], source: &File, payload: &[u8]) -> Result<()> {
    let after = files(client).await?;
    let mut selected = after.iter().filter(|file| file.name.as_deref() == Some(DESTINATION));
    let copy = selected
        .next()
        .filter(|file| file.id.is_some() && file.id != source.id && same_bytes(file, payload))
        .ok_or_else(|| {
            assertion(
                guest.name(),
                "/file/copy",
                "copied identity, size or bytes did not match",
            )
        })?;
    if selected.next().is_some()
        || after
            .iter()
            .filter(|file| file.name.as_deref() != Some(DESTINATION))
            .ne(before.iter())
    {
        return Err(assertion(
            guest.name(),
            "/file/copy",
            "copy changed source or independent files",
        ));
    }
    let id = copy
        .id
        .as_ref()
        .ok_or_else(|| assertion(guest.name(), "/file/copy", "copied ID missing"))?;
    let response = call(
        client,
        "/file/get",
        &[
            ("number", Some(id.as_str().as_bytes())),
            ("value-name", Some(b"contents")),
        ],
    )
    .await?;
    let empty_omission = payload.is_empty() && response.completion.is_empty();
    if !response.rows.is_empty()
        || !(empty_omission || response.completion.len() == 1 && response.completion.get("ret") == Some(payload))
    {
        return Err(assertion(
            guest.name(),
            "/file/copy",
            "copied scalar bytes did not match",
        ));
    }
    Ok(())
}

/// Remove only the constructor's new destination ID, even when verification failed.
async fn restore(guest: &MikrotikD, client: &Client, before: &[File]) -> Result<()> {
    let after = files(client).await?;
    for copy in after.iter().filter(|file| file.name.as_deref() == Some(DESTINATION)) {
        let id = copy
            .id
            .as_ref()
            .filter(|id| !before.iter().any(|file| file.id.as_ref() == Some(id)))
            .ok_or_else(|| assertion(guest.name(), "/file/remove", "copy cleanup ID is absent or preexisting"))?;
        call(client, "/file/remove", &[("numbers", Some(id.as_str().as_bytes()))]).await?;
    }
    if files(client).await? != before {
        return Err(assertion(
            guest.name(),
            "/file/remove",
            "copy cleanup changed original files",
        ));
    }
    Ok(())
}

/// Missing contents can represent an empty native file only with an explicit zero size.
fn same_bytes(file: &File, payload: &[u8]) -> bool {
    file.size.map(RouterOsByteSize::bytes) == u64::try_from(payload.len()).ok()
        && (file.contents.as_ref().map(SensitiveBytes::expose_secret) == Some(payload)
            || payload.is_empty() && file.contents.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_preserves_non_utf8_bytes_and_requires_explicit_empty_size() {
        let payload = &[0, 255, 254, b'\n'];
        let mut file = File {
            size: Some("4".parse().unwrap()),
            contents: Some(serde_json::from_value(serde_json::json!(payload)).unwrap()),
            ..File::default()
        };
        assert!(same_bytes(&file, payload));
        assert!(!same_bytes(&file, &[0, 255, 254]));
        file.contents = None;
        assert!(!same_bytes(&file, payload));
        assert!(!same_bytes(&file, b""));
        file.size = Some("0".parse().unwrap());
        assert!(same_bytes(&file, b""));
        file.size = None;
        assert!(!same_bytes(&file, b""));
    }
}
