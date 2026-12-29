// SPDX-License-Identifier: MIT OR Apache-2.0

//! Change only a newly created bridge and verify its cleanup.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::RouterOsId;
use mikrotik_types::api::interface::Bridge;
use tokio::time::sleep;
use tokio::time::timeout;

use super::CALL_DEADLINE;
use super::FIXTURE_NAME;
use super::assertion;
use super::call;
use crate::Error;
use crate::Result;

/// Set a new owned row, remove it even after a failed change, and verify absence.
pub(super) async fn exercise(client: &Client, router: &str) -> Result<RouterOsId> {
    sleep(Duration::from_secs(1)).await;
    let command = "/interface/bridge/add";
    let result = timeout(
        CALL_DEADLINE,
        client.call_with_completion(
            command,
            &[("name", Some(FIXTURE_NAME)), ("comment", Some("audit-created"))],
        ),
    )
    .await
    .map_err(|_| {
        Error::Client(ClientError::Timeout {
            operation: command,
            duration: CALL_DEADLINE,
        })
    })??;
    let id = result
        .completion
        .get("ret")
        .and_then(|id| id.parse::<RouterOsId>().ok())
        .ok_or_else(|| assertion(router, command, "new owned bridge returned no valid identifier"))?;
    let number = id.to_string();
    sleep(Duration::from_millis(200)).await;
    let changed = change(client, router, &number).await;
    sleep(Duration::from_millis(200)).await;
    let removed = call(client, "/interface/bridge/remove", &[("numbers", Some(&number))]).await;
    let cleanup = async {
        let rows = call(client, "/interface/bridge/print", &[]).await?;
        let rows = Client::decode_rows::<Bridge>("/interface/bridge/print", &rows)?;
        if rows.iter().any(|row| {
            row.id.as_ref() == Some(&id) || row.name.as_ref().is_some_and(|name| name.as_str() == FIXTURE_NAME)
        }) {
            return Err(assertion(
                router,
                "/interface/bridge/remove",
                "owned notification bridge survived cleanup",
            ));
        }
        Ok(())
    }
    .await;
    let mut failures = [changed.err(), removed.err(), cleanup.err()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    if failures.len() == 1 {
        return Err(failures.remove(0));
    }
    if !failures.is_empty() {
        return Err(Error::FixtureFailures {
            router: router.to_owned(),
            failures,
        });
    }
    Ok(id)
}

/// Confirm a changed property on the exact created identifier.
async fn change(client: &Client, router: &str, number: &str) -> Result<()> {
    call(
        client,
        "/interface/bridge/set",
        &[("numbers", Some(number)), ("comment", Some("audit-changed"))],
    )
    .await?;
    let rows = call(client, "/interface/bridge/print", &[]).await?;
    let rows = Client::decode_rows::<Bridge>("/interface/bridge/print", &rows)?;
    if !rows.iter().any(|row| {
        row.id.as_ref().is_some_and(|id| id.to_string() == number)
            && row.comment.as_deref() == Some("audit-changed")
            && row.name.as_ref().is_some_and(|name| name.as_str() == FIXTURE_NAME)
    }) {
        return Err(assertion(
            router,
            "/interface/bridge/set",
            "owned notification comment readback differed",
        ));
    }
    Ok(())
}
