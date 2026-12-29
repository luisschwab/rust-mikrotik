// SPDX-License-Identifier: MIT OR Apache-2.0

//! Two owned sleeping scripts witness job getters and selective cancellation.
mod rejections;
use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_types::api::system::ScriptEnvironment;
use mikrotik_types::api::system::ScriptJob;
use mikrotik_types::primitives::RouterOsId;
use tokio::time::sleep;
use tokio::time::timeout;

use crate::MikrotikD;
use crate::Result;
use crate::binary_script::environment;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Marker names are checked for collision before either asynchronous script starts.
const NAMES: [&str; 2] = ["auditHeldJobFirst", "auditHeldJobPeer"];

/// Strict job fields and separately checked native rejection outcomes.
#[derive(Debug)]
pub struct ScriptJobAudit {
    /// Fields observed in positively owned live jobs.
    pub fields: BTreeSet<String>,
    /// Whether reset explicitly reports that its command is unavailable.
    pub reset_unavailable: bool,
}

/// Verify two returned job IDs, exact owner scalars, selective cancellation, and cleanup.
///
/// Volatile `.nextid` linkage and unrelated API request jobs cannot establish
/// fixture ownership. Only constructor-returned IDs are removed. Persistent
/// globals use byte-preserving typed reads and restore the prior inventory.
///
/// # Errors
/// Returns API, decoding, asynchronous-start, ownership, or cleanup failures.
pub async fn audit_script_jobs(guest: &MikrotikD) -> Result<ScriptJobAudit> {
    let client = guest.client().await?;
    let (before, _) = environment(&client).await?;
    if before
        .iter()
        .any(|row| row.name.as_ref().is_some_and(|name| NAMES.contains(&name.as_str())))
    {
        return Err(assertion(guest.name(), "/execute", "owned job marker already exists"));
    }
    let mut handles = Vec::new();
    let exercise = exercise(&client, guest.name(), &mut handles).await;
    let cleanup = cleanup(&client, guest.name(), &handles, &before).await;
    finish(guest.name(), exercise, cleanup)
}

/// A surviving peer prevents a broad cancellation from satisfying the target assertion.
async fn exercise(client: &Client, router: &str, handles: &mut Vec<String>) -> Result<ScriptJobAudit> {
    for name in NAMES {
        let source = format!(":global {name} \"started\"; :delay 2m;");
        let result = call(client, "/execute", &[("script", Some(&source))]).await?;
        let id = result
            .completion
            .get("ret")
            .filter(|id| id.parse::<RouterOsId>().is_ok())
            .ok_or_else(|| assertion(router, "/execute", "sleeping job returned no valid owned ID"))?;
        if handles.contains(id) {
            return Err(assertion(router, "/execute", "sleeping jobs returned duplicate IDs"));
        }
        handles.push(id.clone());
    }
    wait_markers(client, router).await?;
    let (jobs, fields) = read::<ScriptJob>(client, "/system/script/job/print").await?;
    let owned: Vec<_> = handles
        .iter()
        .map(|id| {
            find(&jobs, id)
                .cloned()
                .ok_or_else(|| assertion(router, "/system/script/job/print", "returned sleeping job is absent"))
        })
        .collect::<Result<_>>()?;
    for (id, job) in handles.iter().zip(&owned) {
        let owner = job
            .owner
            .as_deref()
            .filter(|owner| !owner.is_empty())
            .ok_or_else(|| assertion(router, "/system/script/job/get", "owned job has no owner"))?;
        let result = call(
            client,
            "/system/script/job/get",
            &[("number", Some(id)), ("value-name", Some("owner"))],
        )
        .await?;
        if !result.rows.is_empty()
            || result.completion.len() != 1
            || result.completion.get("ret").map(String::as_str) != Some(owner)
        {
            return Err(assertion(
                router,
                "/system/script/job/get",
                "owner scalar differs from the owned typed job",
            ));
        }
    }
    let reset_unavailable = rejections::audit(client, router, handles, &owned).await?;
    call(client, "/system/script/job/remove", &[("numbers", Some(&handles[0]))]).await?;
    wait_absent(client, router, &handles[..1]).await?;
    let (remaining, _) = read::<ScriptJob>(client, "/system/script/job/print").await?;
    let peer = find(&remaining, &handles[1]).ok_or_else(|| {
        assertion(
            router,
            "/system/script/job/remove",
            "independent sleeping peer was removed",
        )
    })?;
    if stable(peer) != stable(&owned[1]) {
        return Err(assertion(
            router,
            "/system/script/job/remove",
            "independent sleeping peer changed",
        ));
    }
    Ok(ScriptJobAudit {
        fields,
        reset_unavailable,
    })
}

/// Only the linked-list successor is volatile for an otherwise unchanged owned job.
fn stable(job: &ScriptJob) -> ScriptJob {
    let mut value = job.clone();
    value.next_id = None;
    value
}

/// A returned handle must agree with a strictly decoded live row.
fn find<'a>(jobs: &'a [ScriptJob], id: &str) -> Option<&'a ScriptJob> {
    jobs.iter()
        .find(|row| row.id.as_ref().is_some_and(|actual| actual.to_string() == id))
}

/// Both persistent public markers must appear before getters or cancellation run.
async fn wait_markers(client: &Client, router: &str) -> Result<()> {
    timeout(Duration::from_secs(5), async {
        loop {
            let (rows, _) = environment(client).await?;
            if NAMES.iter().all(|name| {
                rows.iter().any(|row| {
                    row.name.as_ref().is_some_and(|actual| actual.as_str() == *name)
                        && row
                            .value
                            .as_ref()
                            .is_some_and(|value| value.expose_secret() == b"started")
                })
            }) {
                return Ok(());
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| assertion(router, "/execute", "owned sleeping job startup deadline exceeded"))?
}

/// Poll only owned IDs; normal API request jobs can appear and disappear throughout.
async fn wait_absent(client: &Client, router: &str, ids: &[String]) -> Result<()> {
    timeout(Duration::from_secs(5), async {
        loop {
            let (jobs, _) = read::<ScriptJob>(client, "/system/script/job/print").await?;
            if ids.iter().all(|id| find(&jobs, id).is_none()) {
                return Ok(());
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(|_| {
        assertion(
            router,
            "/system/script/job/remove",
            "owned cancellation deadline exceeded",
        )
    })?
}

/// Remove surviving handles first, then restore all preexisting persistent globals.
async fn cleanup(client: &Client, router: &str, handles: &[String], before: &[ScriptEnvironment]) -> Result<()> {
    let (jobs, _) = read::<ScriptJob>(client, "/system/script/job/print").await?;
    for id in handles.iter().filter(|id| find(&jobs, id).is_some()) {
        call(client, "/system/script/job/remove", &[("numbers", Some(id))]).await?;
    }
    wait_absent(client, router, handles).await?;
    let (globals, _) = environment(client).await?;
    for row in globals
        .iter()
        .filter(|row| row.name.as_ref().is_some_and(|name| NAMES.contains(&name.as_str())))
    {
        let id = row
            .id
            .as_ref()
            .ok_or_else(|| {
                assertion(
                    router,
                    "/system/script/environment/remove",
                    "owned job marker has no ID",
                )
            })?
            .to_string();
        call(client, "/system/script/environment/remove", &[("numbers", Some(&id))]).await?;
    }
    if environment(client).await?.0 != before {
        return Err(assertion(
            router,
            "/system/script/environment/remove",
            "preexisting persistent globals changed",
        ));
    }
    Ok(())
}
