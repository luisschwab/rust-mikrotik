// SPDX-License-Identifier: MIT OR Apache-2.0

//! Private scripting values must retain arbitrary wire bytes through their lifecycle.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_types::api::system::ScriptEnvironment;
use mikrotik_types::primitives::SensitiveBytes;
use tokio::time::Instant;
use tokio::time::sleep;

use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call_binary as call;
use crate::owned_calls::finish;

/// No preexisting variable with this name may be changed.
const NAME: &str = "auditBinaryVariable";
/// Independent positively created peer witnesses unintended broad changes.
const PEER: &str = "auditBinaryPeer";
/// Match the actual scripting escape capture, including embedded NUL.
const INITIAL: &[u8] = &[255, 0, 254];
/// Exercise a different binary sequence and then explicit empty replacement.
const REPLACEMENT: &[u8] = &[0, 254, 255, 65];
/// Every call and asynchronous script startup have bounded deadlines.
const DEADLINE: Duration = Duration::from_secs(10);

/// Check owned binary globals, scalar getters, typed rows, mutations, and cleanup.
///
/// `/execute` starts asynchronously, so creation is positively witnessed before
/// any mutation. Values remain private; only observed field names are returned.
///
/// # Errors
/// Returns contextual API, timeout, decoding, ownership, or postcondition failures.
/// Independent exercise and cleanup failures are both preserved.
pub async fn audit_binary_script_environment(guest: &MikrotikD) -> Result<BTreeSet<String>> {
    let client = guest.client().await?;
    let (before, _) = environment(&client).await?;
    if before.iter().any(|row| {
        row.name
            .as_ref()
            .is_some_and(|name| [NAME, PEER].contains(&name.to_string().as_str()))
    }) {
        return Err(assertion(guest.name(), "/execute", "private variable already exists"));
    }
    call(
        &client,
        "/execute",
        &[(
            "script",
            Some(b":global auditBinaryVariable \"\\FF\\00\\FE\"; :global auditBinaryPeer \"audit-peer\";"),
        )],
    )
    .await?;
    let exercise = exercise(guest, &client).await;
    let cleanup = cleanup(guest, &client, &before).await;
    finish(guest.name(), exercise, cleanup)
}

/// Wait for the exact owned global before exercising its getter and replacements.
async fn exercise(guest: &MikrotikD, client: &Client) -> Result<BTreeSet<String>> {
    let mut fields = wait_owned(guest, client).await?;
    root_noops(guest, client).await?;
    for value in [INITIAL, REPLACEMENT, b"".as_slice()] {
        if value != INITIAL {
            call(
                client,
                "/system/script/environment/set",
                &[("numbers", Some(NAME.as_bytes())), ("value", Some(value))],
            )
            .await?;
        }
        let scalar = call(
            client,
            "/system/script/environment/get",
            &[("number", Some(NAME.as_bytes())), ("value-name", Some(b"value"))],
        )
        .await?;
        if !scalar.rows.is_empty() || scalar.completion.len() != 1 || scalar.completion.get("ret") != Some(value) {
            return Err(assertion(
                guest.name(),
                "/system/script/environment/get",
                "private scalar bytes differ",
            ));
        }
        let (rows, observed) = environment(client).await?;
        fields.extend(observed);
        let owned: Vec<_> = rows
            .iter()
            .filter(|row| row.name.as_ref().is_some_and(|name| name.to_string() == NAME))
            .collect();
        if owned.len() != 1 || owned[0].value.as_ref().map(SensitiveBytes::expose_secret) != Some(value) {
            return Err(assertion(
                guest.name(),
                "/system/script/environment/print",
                "typed private bytes differ",
            ));
        }
    }
    Ok(fields)
}

/// Remove only our name and require complete preservation of the preexisting environment.
async fn cleanup(guest: &MikrotikD, client: &Client, before: &[ScriptEnvironment]) -> Result<()> {
    let (rows, _) = environment(client).await?;
    for name in [NAME, PEER] {
        if rows
            .iter()
            .any(|row| row.name.as_ref().is_some_and(|actual| actual.to_string() == name))
        {
            call(
                client,
                "/system/script/environment/remove",
                &[("numbers", Some(name.as_bytes()))],
            )
            .await?;
        }
    }
    if environment(client).await?.0 != before {
        return Err(assertion(
            guest.name(),
            "/system/script/environment/remove",
            "preexisting globals changed",
        ));
    }
    Ok(())
}

/// Decode every field strictly, returning no private values in evidence metadata.
pub(super) async fn environment(client: &Client) -> Result<(Vec<ScriptEnvironment>, BTreeSet<String>)> {
    let result = call(client, "/system/script/environment/print", &[]).await?;
    let rows = Client::decode_binary_rows("/system/script/environment/print", &result.rows)?;
    let fields = result
        .rows
        .iter()
        .flat_map(|row| row.attributes().map(|(key, _)| key.into()))
        .collect();
    Ok((rows, fields))
}

/// Both variables must exist with their exact private initial values before testing no-ops.
async fn wait_owned(guest: &MikrotikD, client: &Client) -> Result<BTreeSet<String>> {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let (rows, fields) = environment(client).await?;
        if rows.iter().any(|row| {
            row.name.as_ref().is_some_and(|name| name.to_string() == NAME)
                && row.value.as_ref().map(SensitiveBytes::expose_secret) == Some(INITIAL)
        }) && rows.iter().any(|row| {
            row.name.as_ref().is_some_and(|name| name.to_string() == PEER)
                && row.value.as_ref().map(SensitiveBytes::expose_secret) == Some(b"audit-peer".as_slice())
        }) {
            return Ok(fields);
        }
        if Instant::now() >= deadline {
            return Err(assertion(
                guest.name(),
                "/execute",
                "owned binary global was not positively created",
            ));
        }
        sleep(Duration::from_millis(25)).await;
    }
}

/// Root requests without a continuation preserve the binary target and independent peer.
async fn root_noops(guest: &MikrotikD, client: &Client) -> Result<()> {
    let before = environment(client).await?.0;
    for command in ["/global", "/local", "/set"] {
        for marker in [b"audit-root-first".as_slice(), b"audit-root-second".as_slice()] {
            let result = call(
                client,
                command,
                &[("name", Some(NAME.as_bytes())), ("value", Some(marker))],
            )
            .await?;
            if !result.rows.is_empty() || !result.completion.is_empty() || environment(client).await?.0 != before {
                return Err(assertion(
                    guest.name(),
                    command,
                    "root assignment changed the binary global or its independent peer",
                ));
            }
        }
    }
    Ok(())
}
