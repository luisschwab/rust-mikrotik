// SPDX-License-Identifier: MIT OR Apache-2.0

//! Runtime mutations require complete target and peer postconditions.

use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_types::api::ip::ProxyConnection;
use mikrotik_types::api::ip::SocksConnection;
use serde::de::DeserializeOwned;
use tokio::time::sleep;
use tokio::time::timeout;

use super::ProxyResetOutcome;
use super::flows;
use super::upstream::Upstream;
use crate::Error;
use crate::MikrotikD;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::finish;
use crate::owned_calls::read;

/// Hold two complete proxy connection pairs and remove only the first.
pub(super) async fn proxy(guest: &MikrotikD, client: &Client) -> Result<(BTreeSet<String>, ProxyResetOutcome)> {
    let upstream = Upstream::start().await?;
    let mut peers = Vec::new();
    let exercise = async {
        call(
            client,
            "/ip/proxy/set",
            &[("enabled", Some("yes")), ("port", Some("80"))],
        )
        .await?;
        peers.push(flows::open(guest, &upstream, false, 1).await?);
        let (first, _) = read::<ProxyConnection>(client, "/ip/proxy/connections/print").await?;
        peers.push(flows::open(guest, &upstream, false, 2).await?);
        let (both, fields) = read::<ProxyConnection>(client, "/ip/proxy/connections/print").await?;
        if first.len() != 2 || both.len() != 4 || !first.iter().all(|row| both.contains(row)) {
            return Err(assertion(
                guest.name(),
                "/ip/proxy/connections/print",
                "two stable owned connection pairs were not observed",
            ));
        }
        getters(
            client,
            "/ip/proxy/connections/print",
            "/ip/proxy/connections/get",
            &[
                "src-address",
                "dst-address",
                "last-protocol",
                "state",
                "server",
                "client",
            ],
        )
        .await?;
        let reset_outcome = proxy_resets(client, guest.name(), &both).await?;
        let target = first
            .iter()
            .find(|row| row.client == Some(true))
            .and_then(|row| row.id.as_ref())
            .ok_or_else(|| {
                assertion(
                    guest.name(),
                    "/ip/proxy/connections/remove",
                    "owned client connection has no ID",
                )
            })?
            .to_string();
        call(client, "/ip/proxy/connections/remove", &[("numbers", Some(&target))]).await?;
        let (remaining, _) = read::<ProxyConnection>(client, "/ip/proxy/connections/print").await?;
        let expected: Vec<_> = both.into_iter().filter(|row| !first.contains(row)).collect();
        if remaining != expected {
            return Err(assertion(
                guest.name(),
                "/ip/proxy/connections/remove",
                "removal did not preserve the independent peer pair",
            ));
        }
        Ok((fields, reset_outcome))
    }
    .await;
    drop(peers);
    let cleanup = async {
        upstream.finish().await?;
        empty::<ProxyConnection>(client, "/ip/proxy/connections/print").await?;
        call(client, "/ip/proxy/set", &[("enabled", Some("no"))]).await?;
        Ok(())
    }
    .await;
    finish(guest.name(), exercise, cleanup)
}

/// Distinct valid selectors and unchanged complete live inventories distinguish native rejection from bad IDs.
async fn proxy_resets(client: &Client, router: &str, before: &[ProxyConnection]) -> Result<ProxyResetOutcome> {
    let command = "/ip/proxy/connections/reset";
    let ids: Vec<_> = before
        .iter()
        .filter(|row| row.client == Some(true))
        .filter_map(|row| row.id.as_ref())
        .map(ToString::to_string)
        .collect();
    if ids.len() != 2 || ids[0] == ids[1] {
        return Err(assertion(
            router,
            command,
            "two positively owned client IDs are required",
        ));
    }
    let mut outcomes = Vec::new();
    for id in ids {
        let unavailable = reset(client, command, &id, true).await?;
        outcomes.push(if unavailable {
            ProxyResetOutcome::Unavailable
        } else {
            ProxyResetOutcome::NativeRejected
        });
        if read::<ProxyConnection>(client, "/ip/proxy/connections/print")
            .await?
            .0
            .as_slice()
            != before
        {
            return Err(assertion(
                router,
                command,
                "reset changed the owned target or independent live peer",
            ));
        }
    }
    if outcomes[0] != outcomes[1] {
        return Err(assertion(
            router,
            command,
            "reset availability differs between valid owned selectors",
        ));
    }
    Ok(outcomes[0])
}

/// Positively exercise SOCKS rows while retaining native mutation defects explicitly.
pub(super) async fn socks(guest: &MikrotikD, client: &Client) -> Result<(BTreeSet<String>, bool)> {
    let upstream = Upstream::start().await?;
    let mut peers = Vec::new();
    let exercise = async {
        call(
            client,
            "/ip/socks/set",
            &[
                ("enabled", Some("yes")),
                ("port", Some("80")),
                ("connection-idle-timeout", Some("5s")),
            ],
        )
        .await?;
        for marker in [1, 2] {
            peers.push(flows::open(guest, &upstream, true, marker).await?);
        }
        let (before, fields) = read::<SocksConnection>(client, "/ip/socks/connections/print").await?;
        if before.len() != 2
            || before
                .iter()
                .any(|row| row.tx == Some(0) || row.rx == Some(0) || row.id.is_none())
        {
            return Err(assertion(
                guest.name(),
                "/ip/socks/connections/print",
                "two populated owned SOCKS flows were not observed",
            ));
        }
        getters(
            client,
            "/ip/socks/connections/print",
            "/ip/socks/connections/get",
            &["src-address", "dst-address", "type"],
        )
        .await?;
        // Native v7 reset/remove defects can strand flows and hang listener shutdown.
        // They remain captured regressions and open gaps, rather than corrupting a shared guest.
        let unavailable = if guest.config.version.as_str().starts_with("6.") {
            let id = before[0]
                .id
                .as_ref()
                .ok_or_else(|| {
                    assertion(
                        guest.name(),
                        "/ip/socks/connections/reset",
                        "owned reset target has no ID",
                    )
                })?
                .to_string();
            reset(client, "/ip/socks/connections/reset", &id, true).await?
        } else {
            false
        };
        Ok((fields, unavailable))
    }
    .await;
    drop(peers);
    let cleanup = async {
        upstream.finish().await?;
        empty::<SocksConnection>(client, "/ip/socks/connections/print").await?;
        call(client, "/ip/socks/set", &[("enabled", Some("no"))]).await?;
        Ok(())
    }
    .await;
    finish(guest.name(), exercise, cleanup)
}

/// Exact printed stable properties must agree with each row's scalar getter.
pub(super) async fn getters(
    client: &Client,
    print: &'static str,
    get: &'static str,
    properties: &[&str],
) -> Result<()> {
    let rows = call(client, print, &[]).await?.rows;
    for row in rows {
        let id = row
            .get(".id")
            .ok_or_else(|| assertion("owned-proxy", print, "runtime row has no ID"))?;
        for property in properties {
            let expected = row
                .get(*property)
                .ok_or_else(|| assertion("owned-proxy", print, "runtime property is absent"))?;
            let actual = call(client, get, &[("number", Some(id)), ("value-name", Some(property))]).await?;
            if !actual.rows.is_empty() || actual.completion.len() != 1 || actual.completion.get("ret") != Some(expected)
            {
                return Err(assertion(
                    "owned-proxy",
                    get,
                    "scalar getter differs from the held runtime row",
                ));
            }
        }
    }
    Ok(())
}

/// Absent commands and exact native defects are distinguished from successful no-ops.
async fn reset(client: &Client, command: &'static str, id: &str, vendor: bool) -> Result<bool> {
    let result = call(client, command, &[("numbers", Some(id))]).await;
    match result {
        Err(Error::Client(ClientError::UnsupportedCommand { command: path, .. })) if path == command => Ok(true),
        Ok(reply) if !vendor && reply.rows.is_empty() && reply.completion.is_empty() => Ok(false),
        result if vendor && vendor_rejection(&result, command) => Ok(false),
        Err(error) => Err(error),
        Ok(_) => Err(assertion(
            "owned-proxy",
            command,
            "reset outcome differs from the captured contract",
        )),
    }
}

/// A native implementation failure is never classified as unsupported.
pub(super) fn vendor_rejection<T>(result: &Result<T>, command: &str) -> bool {
    matches!(result, Err(Error::Client(ClientError::Trap { command: path, category: None, message })) if path == command && message == "error - contact MikroTik support and send a supout file (3)")
}

/// Upstream shutdown precedes listener restoration to avoid the captured v7 disable hang.
async fn empty<T: DeserializeOwned>(client: &Client, command: &'static str) -> Result<()> {
    timeout(Duration::from_secs(10), async {
        while !read::<T>(client, command).await?.0.is_empty() {
            sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    })
    .await
    .map_err(|_| assertion("owned-proxy", command, "owned streams did not leave the runtime table"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_native_runtime_defects_remain_distinct_from_command_absence() {
        let captures: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/chr-proxy-runtime-native-errors.json"
        ))
        .unwrap();
        let mut defects = 0;
        let mut absent = 0;
        for capture in captures.as_array().unwrap() {
            let command = capture["command"].as_str().unwrap();
            assert!(capture["rows"].as_array().unwrap().is_empty());
            assert_eq!(capture["completion"], serde_json::json!({}));
            let message = capture["traps"][0]["message"].as_str().unwrap();
            if message == "no such command" {
                let error: Result<()> = Err(Error::Client(ClientError::UnsupportedCommand {
                    command: command.into(),
                    message: message.into(),
                }));
                assert!(!vendor_rejection(&error, command));
                absent += 1;
            } else {
                let error: Result<()> = Err(Error::Client(ClientError::Trap {
                    command: command.into(),
                    category: None,
                    message: message.into(),
                }));
                assert!(vendor_rejection(&error, command));
                assert!(!vendor_rejection(&error, "/unrelated/reset"));
                defects += 1;
            }
        }
        assert_eq!(defects, 4);
        assert_eq!(absent, 2);
        let wrong_argument: Result<()> = Err(Error::Client(ClientError::Trap {
            command: "/ip/proxy/connections/reset".into(),
            category: None,
            message: "missing =.id=".into(),
        }));
        assert!(!vendor_rejection(&wrong_argument, "/ip/proxy/connections/reset"));
    }
}
