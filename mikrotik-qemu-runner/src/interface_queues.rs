// SPDX-License-Identifier: MIT OR Apache-2.0

//! Isolated virtual interface queues change without affecting management or peer ports.

use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_types::api::queue::QueueInterface;

use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Metadata from checked queue transitions, excluding all configuration values.
#[derive(Debug)]
pub struct InterfaceQueueAudit {
    /// Actual wire field names consumed by the strict queue model.
    pub fields: BTreeSet<String>,
    /// Number of queue inventory rows preserved through every transition.
    pub rows: usize,
}

/// Change the queue on owned `ether2`, check its active queue and getter, and restore all rows.
///
/// Requires a fresh isolated virtual port whose queue differs from both fixture markers.
/// Every other interface, including the management port, must retain its complete typed row.
/// Returned evidence contains observed field names only.
///
/// # Errors
/// Returns API, strict decoding, ownership, transition, or independent restoration failures.
pub async fn audit_interface_queues(guest: &MikrotikD) -> Result<InterfaceQueueAudit> {
    let client = guest.client().await?;
    let (before, mut fields) = read::<QueueInterface>(&client, "/queue/interface/print").await?;
    let target = before
        .iter()
        .find(|row| {
            row.interface
                .as_ref()
                .is_some_and(|interface| interface.as_str() == "ether2")
        })
        .ok_or_else(|| {
            assertion(
                guest.name(),
                "/queue/interface/print",
                "owned virtual queue target is absent",
            )
        })?;
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| {
            assertion(
                guest.name(),
                "/queue/interface/print",
                "owned virtual queue ID is absent",
            )
        })?
        .to_string();
    let original = target
        .queue
        .as_deref()
        .ok_or_else(|| assertion(guest.name(), "/queue/interface/print", "original queue is absent"))?;
    if target.active_queue.as_deref() != Some(original) {
        return Err(assertion(
            guest.name(),
            "/queue/interface/print",
            "fresh queue target is not active",
        ));
    }
    let exercise = transitions(&client, guest.name(), &before, &id, original, &mut fields).await;
    let cleanup = async {
        assign(&client, guest.name(), &id, original).await?;
        let (after, observed) = read::<QueueInterface>(&client, "/queue/interface/print").await?;
        fields.extend(observed);
        if !preserved(&before, &after, &id, original) {
            return Err(assertion(
                guest.name(),
                "/queue/interface/set",
                "original target and complete peer inventory were not restored",
            ));
        }
        getter(&client, guest.name(), &id, original).await
    }
    .await;
    finish(guest.name(), exercise, cleanup)?;
    Ok(InterfaceQueueAudit {
        fields,
        rows: before.len(),
    })
}

/// Both different nondefault choices must change the selected and active queue together.
async fn transitions(
    client: &Client,
    router: &str,
    before: &[QueueInterface],
    id: &str,
    original: &str,
    fields: &mut BTreeSet<String>,
) -> Result<()> {
    getter(client, router, id, original).await?;
    for queue in ["default-small", "default"] {
        if queue == original {
            return Err(assertion(
                router,
                "/queue/interface/set",
                "queue marker collides with the original",
            ));
        }
        assign(client, router, id, queue).await?;
        let (after, observed) = read::<QueueInterface>(client, "/queue/interface/print").await?;
        fields.extend(observed);
        if !preserved(before, &after, id, queue) {
            return Err(assertion(
                router,
                "/queue/interface/set",
                "selected queue, active queue, or independent port configuration did not match",
            ));
        }
        getter(client, router, id, queue).await?;
    }
    Ok(())
}

/// A queue assignment completes without rows or scalar data.
async fn assign(client: &Client, router: &str, id: &str, queue: &str) -> Result<()> {
    let result = call(
        client,
        "/queue/interface/set",
        &[("numbers", Some(id)), ("queue", Some(queue))],
    )
    .await?;
    if !result.rows.is_empty() || !result.completion.is_empty() {
        return Err(assertion(
            router,
            "/queue/interface/set",
            "unexpected queue assignment response",
        ));
    }
    Ok(())
}

/// Native scalar reads must agree with the independently decoded queue inventory.
async fn getter(client: &Client, router: &str, id: &str, queue: &str) -> Result<()> {
    let result = call(
        client,
        "/queue/interface/get",
        &[("number", Some(id)), ("value-name", Some("queue"))],
    )
    .await?;
    if result.rows.is_empty()
        && result.completion.len() == 1
        && result.completion.get("ret").map(String::as_str) == Some(queue)
    {
        Ok(())
    } else {
        Err(assertion(
            router,
            "/queue/interface/get",
            "queue getter does not match the selected typed state",
        ))
    }
}

/// Ignore ordering, retaining exact row identity and every unrelated typed field.
fn preserved(before: &[QueueInterface], after: &[QueueInterface], id: &str, queue: &str) -> bool {
    before.len() == after.len()
        && before.iter().all(|row| {
            let Some(row_id) = &row.id else {
                return false;
            };
            let mut expected = row.clone();
            if row_id.to_string() == id {
                expected.queue = Some(queue.into());
                expected.active_queue = Some(queue.into());
            }
            after.iter().filter(|actual| actual.id.as_ref() == Some(row_id)).count() == 1
                && after.iter().any(|actual| actual == &expected)
        })
        && before
            .iter()
            .any(|row| row.id.as_ref().is_some_and(|row_id| row_id.to_string() == id))
}

#[cfg(test)]
mod tests {
    use mikrotik_types::Row;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        rows: Vec<Row>,
    }

    #[test]
    fn native_interface_queue_changes_preserve_every_peer_and_restore() {
        let captures: Vec<Capture> =
            serde_json::from_str(include_str!("../tests/fixtures/chr-interface-queue-transitions.json")).unwrap();
        assert_eq!(captures.len(), 8);
        for calls in captures.as_chunks::<4>().0 {
            let rows: Vec<Vec<QueueInterface>> = calls
                .iter()
                .map(|call| Client::decode_rows("/queue/interface/print", &call.rows).unwrap())
                .collect();
            let target = rows[0]
                .iter()
                .find(|row| row.interface.as_ref().is_some_and(|name| name.as_str() == "ether2"))
                .unwrap();
            let id = target.id.as_ref().unwrap().to_string();
            for (index, queue) in [(1, "default-small"), (2, "default"), (3, "only-hardware-queue")] {
                assert!(preserved(&rows[0], &rows[index], &id, queue));
            }
            assert!(!preserved(&rows[0], &rows[0], &id, "default-small"));
            let mut wrong = rows[1].clone();
            wrong
                .iter_mut()
                .find(|row| row.id.as_ref() == target.id.as_ref())
                .unwrap()
                .active_queue = Some("only-hardware-queue".into());
            assert!(!preserved(&rows[0], &wrong, &id, "default-small"));
            let mut wrong = rows[1].clone();
            wrong
                .iter_mut()
                .find(|row| row.id.as_ref() != target.id.as_ref())
                .unwrap()
                .queue = Some("default-small".into());
            assert!(!preserved(&rows[0], &wrong, &id, "default-small"));
        }
    }
}
