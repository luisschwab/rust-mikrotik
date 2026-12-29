// SPDX-License-Identifier: MIT OR Apache-2.0

//! Separate owned memory buffers prove targeted clearing and peer preservation.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::Row;
use mikrotik_types::api::system::LogEntry;
use mikrotik_types::api::system::LoggingAction;
use mikrotik_types::api::system::LoggingRule;
use mikrotik_types::primitives::RouterOsId;
use tokio::time::timeout;

use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Reserved alphanumeric action names satisfy the actual constructor grammar.
const NAMES: [&str; 2] = ["auditMemoryfirst", "auditMemorypeer"];
/// Public, nonconstant payloads distinguish the two positively populated buffers.
const MARKERS: [&str; 2] = ["audit-buffer-first", "audit-buffer-second"];

/// Metadata from strictly decoded owned buffers after restoration succeeds.
#[derive(Debug)]
pub struct LogBufferAudit {
    /// Actual fields in memory action records.
    pub action_fields: BTreeSet<String>,
    /// Actual fields in positively populated log records.
    pub log_fields: BTreeSet<String>,
    /// Whether this release explicitly rejects the clear command as unsupported.
    pub clear_unavailable: bool,
}

/// Populate two independent memory actions and clear only the selected action.
///
/// Native `?buffer=name` API queries select buffers without relying on the CLI
/// `where` attribute, which the API accepts but ignores on captured releases.
/// All rules and actions are removed using their constructor-returned IDs.
///
/// # Errors
/// Returns API, strict decoding, collision, isolation, or restoration failures.
pub async fn audit_log_buffers(guest: &MikrotikD) -> Result<LogBufferAudit> {
    let client = guest.client().await?;
    let (actions, _) = read::<LoggingAction>(&client, "/system/logging/action/print").await?;
    let (rules, _) = read::<LoggingRule>(&client, "/system/logging/print").await?;
    if actions
        .iter()
        .any(|row| row.name.as_deref().is_some_and(|name| NAMES.contains(&name)))
    {
        return Err(assertion(
            guest.name(),
            "/system/logging/action/add",
            "reserved memory action already exists",
        ));
    }
    let mut action_ids = Vec::new();
    let mut rule_ids = Vec::new();
    let exercise = exercise(&client, guest.name(), &mut action_ids, &mut rule_ids).await;
    let cleanup = cleanup(&client, guest.name(), &action_ids, &rule_ids, &actions, &rules).await;
    finish(guest.name(), exercise, cleanup)
}

/// Constructor ownership and distinct returned IDs precede any destructive operation.
async fn exercise(
    client: &Client,
    router: &str,
    actions: &mut Vec<String>,
    rules: &mut Vec<String>,
) -> Result<LogBufferAudit> {
    for name in NAMES {
        add(
            client,
            router,
            "/system/logging/action/add",
            &[
                ("name", Some(name)),
                ("target", Some("memory")),
                ("memory-lines", Some("32")),
            ],
            actions,
        )
        .await?;
        add(
            client,
            router,
            "/system/logging/add",
            &[("topics", Some("script,info")), ("action", Some(name))],
            rules,
        )
        .await?;
    }
    let (rows, action_fields) = read::<LoggingAction>(client, "/system/logging/action/print").await?;
    for (id, name) in actions.iter().zip(NAMES) {
        if !rows.iter().any(|row| {
            row.id.as_ref().is_some_and(|actual| actual.to_string() == *id)
                && row.name.as_deref() == Some(name)
                && row.target.as_deref() == Some("memory")
                && row.memory_lines == Some(32)
        }) {
            return Err(assertion(
                router,
                "/system/logging/action/print",
                "owned memory action differs from its constructor",
            ));
        }
    }
    for marker in MARKERS {
        call(client, "/log/info", &[("message", Some(marker))]).await?;
    }
    let (first, mut log_fields) = buffer(client, NAMES[0]).await?;
    let (peer, peer_fields) = buffer(client, NAMES[1]).await?;
    log_fields.extend(peer_fields);
    for rows in [&first, &peer] {
        if rows.len() != MARKERS.len()
            || MARKERS.iter().any(|marker| {
                !rows.iter().any(|row| {
                    row.message.as_deref() == Some(marker)
                        && row.topics.iter().any(|topic| topic == "script")
                        && row.topics.iter().any(|topic| topic == "info")
                })
            })
        {
            return Err(assertion(
                router,
                "/log/print",
                "native buffer query did not return exactly the public owned markers",
            ));
        }
    }
    if first.iter().any(|row| peer.iter().any(|other| row.id == other.id)) {
        return Err(assertion(router, "/log/print", "native buffer queries overlap"));
    }
    let clear_unavailable = match call(client, "/system/logging/action/clear", &[("action", Some(NAMES[0]))]).await {
        Ok(result) if result.completion.is_empty() && result.rows.iter().all(Row::is_empty) => false,
        Ok(_) => {
            return Err(assertion(
                router,
                "/system/logging/action/clear",
                "unexpected clear response shape",
            ));
        }
        Err(Error::Client(ClientError::UnsupportedCommand { command, .. }))
            if command == "/system/logging/action/clear" =>
        {
            true
        }
        Err(error) => return Err(error),
    };
    let after = buffer(client, NAMES[0]).await?.0;
    if (clear_unavailable && after != first)
        || (!clear_unavailable && !after.is_empty())
        || buffer(client, NAMES[1]).await?.0 != peer
    {
        return Err(assertion(
            router,
            "/system/logging/action/clear",
            "selected buffer or independent peer violates the clear contract",
        ));
    }
    Ok(LogBufferAudit {
        action_fields,
        log_fields,
        clear_unavailable,
    })
}

/// Keep valid returned IDs immediately so later constructor failures still clean up.
async fn add(
    client: &Client,
    router: &str,
    command: &'static str,
    attributes: &[(&str, Option<&str>)],
    ids: &mut Vec<String>,
) -> Result<()> {
    let result = call(client, command, attributes).await?;
    let id = result
        .completion
        .get("ret")
        .filter(|id| id.parse::<RouterOsId>().is_ok())
        .ok_or_else(|| assertion(router, command, "constructor returned no valid owned ID"))?;
    if ids.contains(id) {
        return Err(assertion(router, command, "constructors returned duplicate IDs"));
    }
    ids.push(id.clone());
    Ok(())
}

/// The API can filter on a buffer property without returning it in each row.
async fn buffer(client: &Client, name: &str) -> Result<(Vec<LogEntry>, BTreeSet<String>)> {
    let command = "/log/print";
    let result = timeout(
        Duration::from_secs(10),
        client.call_with_equal_filters(command, &[], &[("buffer", name)]),
    )
    .await
    .map_err(|_| {
        Error::Client(ClientError::Timeout {
            operation: command,
            duration: Duration::from_secs(10),
        })
    })??;
    let rows = Client::decode_rows(command, &result.rows)?;
    let fields = result.rows.iter().flat_map(|row| row.keys().cloned()).collect();
    Ok((rows, fields))
}

/// Restore complete prior inventories, retaining every independent cleanup error.
async fn cleanup(
    client: &Client,
    router: &str,
    actions: &[String],
    rules: &[String],
    before_actions: &[LoggingAction],
    before_rules: &[LoggingRule],
) -> Result<()> {
    let mut failures = Vec::new();
    for (command, ids) in [
        ("/system/logging/remove", rules),
        ("/system/logging/action/remove", actions),
    ] {
        for id in ids {
            if let Err(error) = call(client, command, &[("numbers", Some(id))]).await {
                failures.push(error);
            }
        }
    }
    match read::<LoggingAction>(client, "/system/logging/action/print").await {
        Ok((rows, _)) if rows == before_actions => {}
        Ok(_) => failures.push(assertion(
            router,
            "/system/logging/action/print",
            "prior action inventory was not restored",
        )),
        Err(error) => failures.push(error),
    }
    match read::<LoggingRule>(client, "/system/logging/print").await {
        Ok((rows, _)) if rows == before_rules => {}
        Ok(_) => failures.push(assertion(
            router,
            "/system/logging/print",
            "prior rule inventory was not restored",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_router::Exchange;
    use crate::test_router::Router;

    #[tokio::test]
    async fn targeted_clear_rejects_a_changed_independent_buffer() {
        let print = "/log/print";
        let buffer_rows = |start: usize| {
            MARKERS
                .iter()
                .enumerate()
                .map(|(index, marker)| {
                    Row::from([
                        (".id".into(), format!("*{}", start + index)),
                        ("message".into(), (*marker).into()),
                        ("topics".into(), "script,info".into()),
                    ])
                })
                .collect::<Vec<_>>()
        };
        let first = buffer_rows(1);
        let peer = buffer_rows(3);
        for intact in [true, false] {
            let router = Router::start(vec![
                Exchange::returning("/system/logging/action/add", "*A"),
                Exchange::returning("/system/logging/add", "*1"),
                Exchange::returning("/system/logging/action/add", "*B"),
                Exchange::returning("/system/logging/add", "*2"),
                Exchange::reply(
                    "/system/logging/action/print",
                    &[
                        &[
                            "!re",
                            "=.id=*A",
                            "=name=auditMemoryfirst",
                            "=target=memory",
                            "=memory-lines=32",
                        ],
                        &[
                            "!re",
                            "=.id=*B",
                            "=name=auditMemorypeer",
                            "=target=memory",
                            "=memory-lines=32",
                        ],
                    ],
                ),
                Exchange::reply("/log/info", &[]),
                Exchange::reply("/log/info", &[]),
                Exchange::rows(print, &first),
                Exchange::rows(print, &peer),
                Exchange::reply("/system/logging/action/clear", &[]),
                Exchange::reply(print, &[]),
                Exchange::rows(print, if intact { &peer } else { &peer[..1] }),
            ])
            .await;
            let mut actions = Vec::new();
            let mut rules = Vec::new();
            let result = exercise(&router.client().await, "fixture", &mut actions, &mut rules).await;
            assert_eq!(result.is_ok(), intact, "{result:?}");
            assert_eq!(actions, ["*A", "*B"]);
            assert_eq!(rules, ["*1", "*2"]);
            let requests = router.requests().await;
            assert!(requests[7].contains(&format!("?buffer={}", NAMES[0])));
            assert!(requests[8].contains(&format!("?buffer={}", NAMES[1])));
            assert_eq!(requests[7], requests[10]);
            assert_eq!(requests[8], requests[11]);
        }
    }

    #[tokio::test]
    async fn cleanup_attempts_every_rule_before_actions_and_retains_independent_errors() {
        let rule = "/system/logging/remove";
        let action = "/system/logging/action/remove";
        let router = Router::start(vec![
            Exchange::reply(rule, &[&["!trap", "=message=busy"]]),
            Exchange::reply(rule, &[]),
            Exchange::reply(action, &[]),
            Exchange::reply("/system/logging/action/print", &[]),
            Exchange::reply("/system/logging/print", &[&["!re", "=.id=*1"]]),
        ])
        .await;
        let error = cleanup(
            &router.client().await,
            "fixture",
            &["*A".into()],
            &["*1".into(), "*2".into()],
            &[],
            &[],
        )
        .await
        .unwrap_err();
        assert!(matches!(error,Error::FixtureFailures{failures,..} if failures.len()==2));
        let requests = router.requests().await;
        assert_eq!(requests[1], [rule, "=numbers=*2"]);
        assert_eq!(requests[2], [action, "=numbers=*A"]);
    }
}
