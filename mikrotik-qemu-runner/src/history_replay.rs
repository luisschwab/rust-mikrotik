// SPDX-License-Identifier: MIT OR Apache-2.0

//! Undo and redo must change only the last positively owned bridge construction.

use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::system::HistoryEntry;

use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Collision protection and ownership checks use a dedicated bridge name.
const NAME: &str = "audit-history-replay";

/// Positively witness owned creation, undo removal, redo restoration, and cleanup.
///
/// The caller exclusively owns this guest; history is global, so another fixture
/// must not mutate configuration concurrently. Preexisting bridges are preserved.
///
/// # Errors
/// Returns contextual command, ownership, history, decoding, or state failures.
pub async fn audit_history_replay(guest: &MikrotikD) -> Result<BTreeSet<String>> {
    let client = guest.client().await?;
    let (before, _) = read::<Bridge>(&client, "/interface/bridge/print").await?;
    if before
        .iter()
        .any(|bridge| bridge.name.as_ref().is_some_and(|name| name.to_string() == NAME))
    {
        return Err(assertion(
            guest.name(),
            "/interface/bridge/add",
            "private history bridge already exists",
        ));
    }
    let (history, _) = read::<HistoryEntry>(&client, "/system/history/print").await?;
    let created = call(
        &client,
        "/interface/bridge/add",
        &[
            ("name", Some(NAME)),
            ("auto-mac", Some("no")),
            ("admin-mac", Some("02:00:00:00:00:42")),
        ],
    )
    .await?;
    let id = created.completion.get("ret").cloned().ok_or_else(|| {
        assertion(
            guest.name(),
            "/interface/bridge/add",
            "owned bridge ID was not returned",
        )
    })?;
    let exercise = exercise(&client, guest.name(), &id, &history, &before).await;
    let cleanup = cleanup(&client, guest.name(), &before).await;
    finish(guest.name(), exercise, cleanup)
}

/// Refuse to undo any preexisting history entry, even when the bridge creation succeeded.
async fn exercise(
    client: &Client,
    router: &str,
    id: &str,
    before_history: &[HistoryEntry],
    before: &[Bridge],
) -> Result<BTreeSet<String>> {
    let (created, _) = read::<Bridge>(client, "/interface/bridge/print").await?;
    if !created.iter().any(|row| {
        row.id.as_ref().is_some_and(|actual| actual.to_string() == id)
            && row.name.as_ref().is_some_and(|name| name.to_string() == NAME)
    }) {
        return Err(assertion(
            router,
            "/interface/bridge/print",
            "owned history bridge is absent",
        ));
    }
    let (history, fields) = read::<HistoryEntry>(client, "/system/history/print").await?;
    let top = history
        .first()
        .ok_or_else(|| assertion(router, "/undo", "owned construction has no history"))?;
    if top.id.is_none()
        || before_history.iter().any(|old| old.id == top.id)
        || top.action.as_deref() != Some("device added")
        || top.undoable != Some(true)
    {
        return Err(assertion(
            router,
            "/undo",
            "latest history entry is not the owned construction",
        ));
    }
    call(client, "/undo", &[]).await?;
    if read::<Bridge>(client, "/interface/bridge/print").await?.0 != before {
        return Err(assertion(
            router,
            "/undo",
            "undo did not restore the complete preexisting bridge inventory",
        ));
    }
    call(client, "/redo", &[]).await?;
    if read::<Bridge>(client, "/interface/bridge/print").await?.0 != created {
        return Err(assertion(
            router,
            "/redo",
            "redo did not restore the exact owned bridge configuration",
        ));
    }
    Ok(fields)
}

/// Match the positively created name after redo; its internal ID may be reallocated.
async fn cleanup(client: &Client, router: &str, before: &[Bridge]) -> Result<()> {
    let (rows, _) = read::<Bridge>(client, "/interface/bridge/print").await?;
    for row in rows
        .iter()
        .filter(|row| row.name.as_ref().is_some_and(|name| name.to_string() == NAME))
    {
        let id = row
            .id
            .as_ref()
            .ok_or_else(|| assertion(router, "/interface/bridge/remove", "owned ID is absent"))?
            .to_string();
        call(client, "/interface/bridge/remove", &[("numbers", Some(&id))]).await?;
    }
    if read::<Bridge>(client, "/interface/bridge/print").await?.0 != before {
        return Err(assertion(
            router,
            "/interface/bridge/remove",
            "history cleanup changed preexisting bridges",
        ));
    }
    Ok(())
}
