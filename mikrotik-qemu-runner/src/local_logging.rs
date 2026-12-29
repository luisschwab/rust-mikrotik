// SPDX-License-Identifier: MIT OR Apache-2.0

//! Public log markers witness each root severity through typed local memory rows.

use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_types::api::system::LogEntry;
use mikrotik_types::api::system::LoggingRule;

use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Enable only the otherwise-unobserved script/debug topic during this owned fixture.
const PREFIX: &str = "audit-debug:";

/// Verify two nonconstant messages per severity, with an owned debug memory rule.
///
/// Log entries intentionally remain in the disposable guest's ring buffer;
/// every preexisting entry and logging rule is preserved. Evidence contains
/// only observed field names, never log contents.
///
/// # Errors
/// Returns API, decoding, topic/message, ownership, or rule restoration failures.
pub async fn audit_local_logging(guest: &MikrotikD) -> Result<BTreeSet<String>> {
    let client = guest.client().await?;
    let (rules, _) = read::<LoggingRule>(&client, "/system/logging/print").await?;
    let (before, _) = read::<LogEntry>(&client, "/log/print").await?;
    if rules.iter().any(|row| row.prefix.as_deref() == Some(PREFIX))
        || before.iter().any(|row| {
            row.message
                .as_deref()
                .is_some_and(|message| message.contains("audit-log-"))
        })
    {
        return Err(assertion(
            guest.name(),
            "/log/print",
            "owned log markers or rule already exist",
        ));
    }
    let added = call(
        &client,
        "/system/logging/add",
        &[
            ("topics", Some("script,debug")),
            ("action", Some("memory")),
            ("prefix", Some(PREFIX)),
        ],
    )
    .await?;
    let id = added
        .completion
        .get("ret")
        .ok_or_else(|| assertion(guest.name(), "/system/logging/add", "owned logging rule returned no ID"))?;
    let exercise = exercise(&client, guest.name(), &before, id).await;
    let cleanup = async {
        call(&client, "/system/logging/remove", &[("numbers", Some(id))]).await?;
        if read::<LoggingRule>(&client, "/system/logging/print").await?.0 != rules {
            return Err(assertion(
                guest.name(),
                "/system/logging/remove",
                "preexisting logging rules changed",
            ));
        }
        Ok(())
    }
    .await;
    finish(guest.name(), exercise, cleanup)
}

/// Exact messages and severity topics distinguish the four accepted commands.
async fn exercise(client: &Client, router: &str, before: &[LogEntry], id: &str) -> Result<BTreeSet<String>> {
    let (rules, _) = read::<LoggingRule>(client, "/system/logging/print").await?;
    if !rules.iter().any(|row| {
        row.id.as_ref().is_some_and(|actual| actual.to_string() == id)
            && row.prefix.as_deref() == Some(PREFIX)
            && row.action.as_deref() == Some("memory")
            && row.topics.as_deref() == Some("script,debug")
    }) {
        return Err(assertion(
            router,
            "/system/logging/print",
            "debug constructor differs from its typed rule",
        ));
    }
    for command in ["/log/info", "/log/warning", "/log/error", "/log/debug"] {
        let severity = command
            .strip_prefix("/log/")
            .ok_or_else(|| assertion(router, command, "invalid fixture severity"))?;
        for marker in ["first", "second"] {
            let message = format!("audit-log-{marker}-{severity}");
            let result = call(client, command, &[("message", Some(&message))]).await?;
            if !result.rows.is_empty() || !result.completion.is_empty() {
                return Err(assertion(
                    router,
                    command,
                    "logging returned an unexpected response shape",
                ));
            }
            let expected = if severity == "debug" {
                format!("{PREFIX}: {message}")
            } else {
                message
            };
            let (rows, _) = read::<LogEntry>(client, "/log/print").await?;
            if !rows.iter().any(|row| {
                row.message.as_deref() == Some(&expected)
                    && row.topics.iter().any(|topic| topic == severity)
                    && row.topics.iter().any(|topic| topic == "script")
            }) {
                return Err(assertion(
                    router,
                    command,
                    "public message or script severity is absent",
                ));
            }
            if !before.iter().all(|row| rows.contains(row)) {
                return Err(assertion(
                    router,
                    command,
                    "preexisting log entries changed or were lost",
                ));
            }
        }
    }
    Ok(read::<LogEntry>(client, "/log/print").await?.1)
}
