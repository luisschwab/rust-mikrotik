// SPDX-License-Identifier: MIT OR Apache-2.0

//! Stored-script errors are program results, not evidence of absent API commands.

use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::system::Identity;
use mikrotik_types::api::system::Script;
use mikrotik_types::primitives::RouterOsId;
use mikrotik_types::primitives::SensitiveBytes;

use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::binary_script::environment;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Two distinct owned programs prevent accidental global or wrong-target execution.
const NAMES: [&str; 2] = ["auditLiteralScriptFirst", "auditLiteralScriptPeer"];
/// Every literal previously impersonated a more specific transport classification.
const MARKERS: [&str; 4] = [
    "no such command",
    "permission denied",
    "unknown command",
    "operation not permitted",
];

/// Verify arbitrary script traps against live IDs, execution counters, and unchanged peers.
///
/// Only owned programs are changed or removed. Preexisting scripts, identity,
/// and byte-valued globals are restored or preserved, and evidence contains
/// field names only. Source text remains private in the typed script model.
///
/// # Errors
/// Returns API, strict decoding, literal, execution, peer, or cleanup failures.
pub async fn audit_script_traps(guest: &MikrotikD) -> Result<BTreeSet<String>> {
    let client = guest.client().await?;
    let (before, _) = read::<Script>(&client, "/system/script/print").await?;
    if before
        .iter()
        .any(|row| row.name.as_deref().is_some_and(|name| NAMES.contains(&name)))
    {
        return Err(assertion(
            guest.name(),
            "/system/script/add",
            "owned script name already exists",
        ));
    }
    let globals = environment(&client).await?.0;
    let identity = read::<Identity>(&client, "/system/identity/print").await?.0;
    let mut ids = Vec::new();
    let exercise = async {
        for name in NAMES {
            let result = call(
                &client,
                "/system/script/add",
                &[
                    ("name", Some(name)),
                    ("source", Some(":error \"audit-initial\";")),
                    ("policy", Some("read,write,policy,test")),
                ],
            )
            .await?;
            let id = result
                .completion
                .get("ret")
                .filter(|id| id.parse::<RouterOsId>().is_ok())
                .ok_or_else(|| {
                    assertion(
                        guest.name(),
                        "/system/script/add",
                        "constructor returned no valid owned ID",
                    )
                })?;
            if ids.contains(id) {
                return Err(assertion(guest.name(), "/system/script/add", "constructor IDs overlap"));
            }
            ids.push(id.clone());
        }
        let mut fields = BTreeSet::new();
        for marker in MARKERS {
            for id in &ids {
                fields.extend(run(&client, guest.name(), id, &ids, marker).await?);
                if environment(&client).await?.0 != globals
                    || read::<Identity>(&client, "/system/identity/print").await?.0 != identity
                {
                    return Err(assertion(
                        guest.name(),
                        "/system/script/run",
                        "script error changed identity or persistent globals",
                    ));
                }
            }
        }
        Ok(fields)
    }
    .await;
    let cleanup = cleanup(&client, guest.name(), &ids, &before).await;
    finish(guest.name(), exercise, cleanup)
}

/// A counter transition proves the API command actually executed the supplied program.
async fn run(client: &Client, router: &str, id: &str, ids: &[String], marker: &str) -> Result<BTreeSet<String>> {
    let source = format!(":error \"{marker}\";");
    call(
        client,
        "/system/script/set",
        &[("numbers", Some(id)), ("source", Some(&source))],
    )
    .await?;
    let (before, _) = read::<Script>(client, "/system/script/print").await?;
    let target = find(&before, id)
        .ok_or_else(|| assertion(router, "/system/script/print", "owned source target disappeared"))?;
    if target.source.as_ref().map(SensitiveBytes::expose_secret) != Some(source.as_bytes())
        || target.invalid == Some(true)
    {
        return Err(assertion(
            router,
            "/system/script/set",
            "owned program source differs or is invalid",
        ));
    }
    let name = call(
        client,
        "/system/script/get",
        &[("number", Some(id)), ("value-name", Some("name"))],
    )
    .await?;
    if name.completion.get("ret").map(String::as_str) != target.name.as_deref() {
        return Err(assertion(
            router,
            "/system/script/get",
            "owned program name scalar differs",
        ));
    }
    let count = target.run_count.and_then(|value| value.checked_add(1)).ok_or_else(|| {
        assertion(
            router,
            "/system/script/run",
            "owned execution count is absent or exhausted",
        )
    })?;
    match call(client, "/system/script/run", &[("number", Some(id))]).await {
        Err(Error::Client(ClientError::Trap {
            command,
            category: None,
            message,
        })) if command == "/system/script/run" && message == marker => {}
        Err(error) => return Err(error),
        Ok(_) => {
            return Err(assertion(
                router,
                "/system/script/run",
                "deliberate literal trap was absent",
            ));
        }
    }
    let (after, fields) = read::<Script>(client, "/system/script/print").await?;
    for owned in ids {
        let first = find(&before, owned)
            .ok_or_else(|| assertion(router, "/system/script/run", "owned precondition row disappeared"))?;
        let second = find(&after, owned)
            .ok_or_else(|| assertion(router, "/system/script/run", "owned program or peer was removed"))?;
        if stable(first) != stable(second)
            || (owned == id && second.run_count != Some(count))
            || (owned != id && (first.run_count != second.run_count || first.last_started != second.last_started))
        {
            return Err(assertion(
                router,
                "/system/script/run",
                "execution count, target configuration, or independent peer changed unexpectedly",
            ));
        }
    }
    Ok(fields)
}

/// Linkage and target execution telemetry cannot define program configuration equality.
fn stable(script: &Script) -> Script {
    let mut value = script.clone();
    value.nextid = None;
    value.run_count = None;
    value.last_started = None;
    value
}

/// Bind a returned constructor ID to the strict live row.
fn find<'a>(rows: &'a [Script], id: &str) -> Option<&'a Script> {
    rows.iter()
        .find(|row| row.id.as_ref().is_some_and(|actual| actual.to_string() == id))
}

/// Remove every owned program even if a prior removal fails, preserving all cleanup failures.
async fn cleanup(client: &Client, router: &str, ids: &[String], before: &[Script]) -> Result<()> {
    let mut failures = Vec::new();
    for id in ids {
        if let Err(error) = call(client, "/system/script/remove", &[("numbers", Some(id))]).await {
            failures.push(error);
        }
    }
    match read::<Script>(client, "/system/script/print").await {
        Ok((rows, _)) if rows == before => {}
        Ok(_) => failures.push(assertion(
            router,
            "/system/script/remove",
            "preexisting script inventory was not restored",
        )),
        Err(error) => failures.push(error),
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Error::FixtureFailures {
            router: router.into(),
            failures,
        })
    }
}
