// SPDX-License-Identifier: MIT OR Apache-2.0

//! Positive binary-independent contents and peer controls for the native file reset no-op.

use core::time::Duration;

use mikrotik_client::Error as ClientError;
use mikrotik_types::api::service::File;
use tokio::time::sleep;
use tokio::time::timeout;

use super::Context;
use super::DEADLINE;
use super::empty_response;
use super::mismatch;
use crate::Error;
use crate::Result;
use crate::schema_audit::inventory::CommandExercise;

/// Private target and independent peer filenames.
const NAMES: [&str; 2] = ["audit-owned-reset-0.txt", "audit-owned-reset-1.txt"];
/// Different nonempty contents prove that both positive getters refer to real files.
const PAYLOADS: [&str; 2] = ["audit-owned-first", "audit-owned-peer"];

/// Exercise and clean up each positively created file, retaining cleanup failures.
pub(super) async fn audit(context: &mut Context<'_>) {
    let mut owned = Vec::new();
    if let Err(error) = exercise(context, &mut owned).await {
        context.failed("/file/reset", &error);
    }
    for name in &owned {
        if let Err(error) = context.call("/file/remove", &[("numbers", Some(name))]).await {
            context.failed("/file/remove", &error);
        }
    }
    if !owned.is_empty() {
        match context.rows::<File>("/file/print").await {
            Ok(rows)
                if rows
                    .iter()
                    .any(|row| row.name.as_deref().is_some_and(|name| owned.contains(&name))) =>
            {
                context.failed(
                    "/file/remove",
                    &mismatch("/file/remove", "owned file remained after cleanup"),
                );
            }
            Ok(_) => {}
            Err(error) => context.failed("/file/print", &error),
        }
    }
}

/// Create two distinct files, then assert native reset availability or unchanged contents.
async fn exercise(context: &mut Context<'_>, owned: &mut Vec<&'static str>) -> Result<()> {
    let original = context.rows::<File>("/file/print").await?;
    if original
        .iter()
        .any(|row| row.name.as_deref().is_some_and(|name| NAMES.contains(&name)))
    {
        return Err(mismatch("/file/add", "private file name already exists"));
    }
    for (index, name) in NAMES.into_iter().enumerate() {
        match context
            .call("/file/add", &[("name", Some(name)), ("type", Some("file"))])
            .await
        {
            Ok(_) => {}
            Err(Error::Client(ClientError::UnsupportedCommand { .. })) => {
                let basename = name
                    .strip_suffix(".txt")
                    .ok_or_else(|| mismatch("/file/print", "owned basename missing"))?;
                context.call("/file/print", &[("file", Some(basename))]).await?;
            }
            Err(error) => return Err(error),
        }
        owned.push(name);
        // Legacy print-to-file creation completes asynchronously after !done.
        timeout(DEADLINE, async {
            loop {
                if context
                    .rows::<File>("/file/print")
                    .await?
                    .iter()
                    .any(|row| row.name.as_deref() == Some(name))
                {
                    return Ok::<_, Error>(());
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| Error::CommandTimeout {
            command: "/file/print".into(),
            duration: DEADLINE,
        })??;
        context
            .call(
                "/file/set",
                &[("numbers", Some(name)), ("contents", Some(PAYLOADS[index]))],
            )
            .await?;
    }
    let before = context.rows::<File>("/file/print").await?;
    verify(context, &before).await?;
    match context.call("/file/reset", &[("numbers", Some(NAMES[0]))]).await {
        Err(Error::Client(error @ ClientError::UnsupportedCommand { .. })) => {
            context.unavailable("/file/reset", &error);
            return Ok(());
        }
        Err(error) => return Err(error),
        Ok(result) => empty_response("/file/reset", &result)?,
    }
    let after = context.rows::<File>("/file/print").await?;
    verify(context, &after).await?;
    if before != after {
        return Err(mismatch(
            "/file/reset",
            "accepted reset changed file metadata or an independent peer",
        ));
    }
    context.passed("/file/reset", CommandExercise::CheckedNoOp { assertions: 10 }, 10);
    Ok(())
}

/// Require unique owned files and exact scalar contents for both target and peer.
async fn verify(context: &Context<'_>, rows: &[File]) -> Result<()> {
    for (index, name) in NAMES.into_iter().enumerate() {
        if rows.iter().filter(|row| row.name.as_deref() == Some(name)).count() != 1 {
            return Err(mismatch("/file/print", "owned file is absent or duplicated"));
        }
        let result = context
            .call("/file/get", &[("number", Some(name)), ("value-name", Some("contents"))])
            .await?;
        if !result.rows.is_empty()
            || result.completion.len() != 1
            || result.completion.get("ret").map(String::as_str) != Some(PAYLOADS[index])
        {
            return Err(mismatch(
                "/file/get",
                "owned file contents did not match positive control",
            ));
        }
    }
    Ok(())
}
