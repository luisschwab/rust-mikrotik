// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned text imports must change only positively identified local configuration.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::primitives::InterfaceName;
use tokio::time::sleep;
use tokio::time::timeout;

use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::call_binary;
use crate::owned_calls::finish;
use crate::owned_calls::read;
use crate::owned_calls::read_files;

/// Names are reserved only within a fixture-owned disposable guest.
const FILE: &str = "audit-import-contract.txt";
/// Distinct rows expose accidental changes to the independent peer.
const NAMES: [&str; 2] = ["audit-import-first", "audit-import-peer"];
/// Metadata omits script contents and runtime configuration values.
#[derive(Debug, Default)]
pub struct LocalImportAudit {
    /// Strictly decoded imported bridge fields.
    pub bridge_fields: BTreeSet<String>,
}

/// Import two bridges, replace the first comment, and preserve the peer and original inventory.
///
/// # Errors
/// Returns finite API, decoding, ownership, postcondition, or cleanup failures.
pub async fn audit_local_import(guest: &MikrotikD) -> Result<LocalImportAudit> {
    let client = guest.client().await?;
    let (before, _) = read::<Bridge>(&client, "/interface/bridge/print").await?;
    let files = read_files(&client).await?;
    if before
        .iter()
        .any(|row| NAMES.contains(&row.name.as_ref().map(InterfaceName::as_str).unwrap_or_default()))
        || files.iter().any(|row| row.name.as_deref() == Some(FILE))
    {
        return Err(assertion(guest.name(), "/import", "owned import names already exist"));
    }
    let exercise = exercise(&client, guest.name(), &before).await;
    let cleanup = cleanup(&client, guest.name(), &before).await;
    finish(guest.name(), exercise, cleanup)
}

/// Both import calls require constructor/readback evidence and a nonconstant transition.
async fn exercise(client: &Client, router: &str, before: &[Bridge]) -> Result<LocalImportAudit> {
    match call(client, "/file/add", &[("name", Some(FILE)), ("type", Some("file"))]).await {
        Ok(_) => {}
        Err(Error::Client(ClientError::UnsupportedCommand { command, .. })) if command == "/file/add" => {
            call_binary(client, "/file/print", &[("file", Some(b"audit-import-contract"))]).await?;
        }
        Err(error) => return Err(error),
    }
    timeout(Duration::from_secs(10), async {
        while !read_files(client)
            .await?
            .iter()
            .any(|row| row.name.as_deref() == Some(FILE))
        {
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<(), Error>(())
    })
    .await
    .map_err(|_| assertion(router, "/file/print", "owned import file creation deadline exceeded"))??;
    let initial = "/interface bridge add name=audit-import-first comment=audit-first auto-mac=no admin-mac=02:00:00:00:00:51\n/interface bridge add name=audit-import-peer comment=audit-peer auto-mac=no admin-mac=02:00:00:00:00:52\n";
    import(client, initial).await?;
    let (created, mut fields) = read::<Bridge>(client, "/interface/bridge/print").await?;
    if created.len() != before.len() + 2 || !before.iter().all(|row| created.contains(row)) {
        return Err(assertion(
            router,
            "/import",
            "import changed preexisting bridges or did not create two rows",
        ));
    }
    for (name, comment) in NAMES.iter().zip(["audit-first", "audit-peer"]) {
        if !created.iter().any(|row| {
            row.name.as_ref().map(InterfaceName::as_str) == Some(name)
                && row.comment.as_deref() == Some(comment)
                && row.id.is_some()
        }) {
            return Err(assertion(
                router,
                "/import",
                "imported constructor differs from the typed bridge row",
            ));
        }
    }
    import(
        client,
        "/interface bridge set [find where name=audit-import-first] comment=audit-replaced\n",
    )
    .await?;
    let (updated, observed) = read::<Bridge>(client, "/interface/bridge/print").await?;
    fields.extend(observed);
    let mut expected = created;
    let first = expected
        .iter_mut()
        .find(|row| row.name.as_ref().map(InterfaceName::as_str) == Some(NAMES[0]))
        .ok_or_else(|| assertion(router, "/import", "owned import target disappeared"))?;
    first.comment = Some("audit-replaced".into());
    if updated != expected {
        return Err(assertion(
            router,
            "/import",
            "second import did not preserve the complete independent peer inventory",
        ));
    }
    Ok(LocalImportAudit { bridge_fields: fields })
}

/// Exact file contents must be read back before execution is permitted.
async fn import(client: &Client, contents: &str) -> Result<()> {
    call(
        client,
        "/file/set",
        &[("numbers", Some(FILE)), ("contents", Some(contents))],
    )
    .await?;
    let value = call(
        client,
        "/file/get",
        &[("number", Some(FILE)), ("value-name", Some("contents"))],
    )
    .await?;
    if value.completion.get("ret").map(String::as_str) != Some(contents) || !value.rows.is_empty() {
        return Err(assertion(
            "owned-import",
            "/file/get",
            "stored import script differs from the written contents",
        ));
    }
    let reply = call(client, "/import", &[("file-name", Some(FILE))]).await?;
    let captured_success = reply.completion.is_empty()
        || (reply.completion.len() == 1 && reply.completion.get("ret").map(String::as_str) == Some("true"));
    if !reply.rows.is_empty() || !captured_success {
        return Err(assertion(
            "owned-import",
            "/import",
            "completion differs from the captured successful import",
        ));
    }
    Ok(())
}

/// Name collision checks establish ownership before any cleanup by returned runtime ID.
async fn cleanup(client: &Client, router: &str, before: &[Bridge]) -> Result<()> {
    let (current, _) = read::<Bridge>(client, "/interface/bridge/print").await?;
    for row in current
        .iter()
        .filter(|row| NAMES.contains(&row.name.as_ref().map(InterfaceName::as_str).unwrap_or_default()))
    {
        let id = row
            .id
            .as_ref()
            .ok_or_else(|| assertion(router, "/interface/bridge/remove", "owned bridge has no ID"))?
            .to_string();
        call(client, "/interface/bridge/remove", &[("numbers", Some(&id))]).await?;
    }
    let files = read_files(client).await?;
    if let Some(file) = files.iter().find(|row| row.name.as_deref() == Some(FILE)) {
        let id = file
            .id
            .as_ref()
            .ok_or_else(|| assertion(router, "/file/remove", "owned import file has no ID"))?
            .to_string();
        call(client, "/file/remove", &[("numbers", Some(&id))]).await?;
    }
    if read::<Bridge>(client, "/interface/bridge/print").await?.0 != before
        || read_files(client)
            .await?
            .iter()
            .any(|row| row.name.as_deref() == Some(FILE))
    {
        return Err(assertion(
            router,
            "/import",
            "owned import configuration was not restored",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::cleanup;
    use crate::test_router::Exchange;
    use crate::test_router::Router;

    #[tokio::test]
    async fn cleanup_leaves_unrelated_binary_files_untouched() {
        let bridges = || Exchange::reply("/interface/bridge/print", &[]);
        let inventory = || {
            Exchange::binary_row(
                "/file/print",
                &[b"=.id=*8", b"=name=unrelated.bin", b"=contents=\xff\0"],
            )
        };
        let router = Router::start(vec![bridges(), inventory(), bridges(), inventory()]).await;
        cleanup(&router.client().await, "R15", &[]).await.unwrap();
        assert_eq!(router.requests().await.len(), 4);
    }
}
