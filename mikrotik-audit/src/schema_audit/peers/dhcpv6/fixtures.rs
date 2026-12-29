// SPDX-License-Identifier: MIT OR Apache-2.0

//! Seed a finite documentation-prefix pool and one prefix-only client.

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;

use super::RECEIVED_POOL;
use super::SERVER;
use super::SOURCE_POOL;
use super::call;
use crate::Error;
use crate::Result;
use crate::schema_audit::inventory::ArgumentProbeFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::empty_coverage;

/// Accepted seed calls remain evidence if a later protocol transition fails.
pub(super) async fn configure(
    client: &Client,
    server: &Client,
    version: &str,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    let pool = "/ipv6/pool/add";
    call(
        server,
        pool,
        &[
            ("name", Some(SOURCE_POOL)),
            ("prefix", Some("2001:db8:600::/56")),
            ("prefix-length", Some("64")),
        ],
    )
    .await?;
    commands[1].push(seed(pool));
    let command = "/ipv6/dhcp-server/add";
    let mut entry = seed(command);
    let mut attributes = vec![
        ("name", Some(SERVER)),
        ("interface", Some("ether2")),
        ("prefix-pool", Some(SOURCE_POOL)),
        ("lease-time", Some("2m")),
        ("disabled", Some("no")),
    ];
    match call(server, command, &attributes).await {
        Err(Error::Client(ClientError::Trap { message, .. }))
            if version.starts_with('6') && message.contains("unknown parameter") =>
        {
            // Only the pool argument changes; successful readback must confirm the legacy grammar.
            entry.argument_failures.push(ArgumentProbeFailure {
                argument: "prefix-pool".to_owned(),
                kind: CommandFailureKind::Trap,
            });
            attributes[2].0 = "address-pool";
            call(server, command, &attributes).await?;
        }
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    commands[1].push(entry);
    let command = "/ipv6/dhcp-client/add";
    call(
        client,
        command,
        &[
            ("interface", Some("ether2")),
            ("request", Some("prefix")),
            ("pool-name", Some(RECEIVED_POOL)),
            ("pool-prefix-length", Some("64")),
            ("add-default-route", Some("no")),
            ("use-peer-dns", Some("no")),
            ("disabled", Some("no")),
        ],
    )
    .await?;
    commands[0].push(seed(command));
    Ok(())
}

/// A seed is promoted to a verified mutation only after typed readback passes.
fn seed(command: &str) -> CommandCoverage {
    let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Fixture);
    entry.bootstrap_calls = 1;
    entry.exercise = CommandExercise::Bootstrap { calls: 1 };
    entry
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    const REJECTION: &[&[&str]] = &[&["!trap", "=message=unknown parameter"]];

    #[tokio::test]
    async fn legacy_pool_retry_retains_the_rejected_argument_in_evidence() {
        let client = Router::start(vec![Exchange::reply("/ipv6/dhcp-client/add", &[])]).await;
        let server = Router::start(vec![
            Exchange::reply("/ipv6/pool/add", &[]),
            Exchange::reply("/ipv6/dhcp-server/add", REJECTION),
            Exchange::reply("/ipv6/dhcp-server/add", &[]),
        ])
        .await;
        let mut commands = [Vec::new(), Vec::new()];
        configure(&client.client().await, &server.client().await, "6.49.18", &mut commands)
            .await
            .unwrap();
        let requests = server.requests().await;
        let retry: Vec<_> = requests[1]
            .iter()
            .map(|word| word.replace("=prefix-pool=", "=address-pool="))
            .collect();
        assert!(retry.contains(&format!("=address-pool={SOURCE_POOL}")));
        assert_eq!(requests[2], retry);
        assert_eq!(commands[1][1].argument_failures[0].argument, "prefix-pool");
        assert_eq!(commands[1][1].bootstrap_calls, 1);
        assert_eq!(commands[0].len(), 1);
        let requests = client.requests().await;
        assert!(requests[0].contains(&"=request=prefix".into()));
        assert!(requests[0].contains(&"=add-default-route=no".into()));
    }

    #[tokio::test]
    async fn modern_server_rejection_preserves_only_the_accepted_pool() {
        let server = Router::start(vec![
            Exchange::reply("/ipv6/pool/add", &[]),
            Exchange::reply("/ipv6/dhcp-server/add", REJECTION),
        ])
        .await;
        let mut commands = [Vec::new(), Vec::new()];
        let connection = server.client().await;
        let error = configure(&connection, &connection, "7.24.8", &mut commands)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Client(ClientError::Trap { .. })));
        assert!(commands[0].is_empty());
        assert_eq!(commands[1].len(), 1);
        assert_eq!(server.requests().await.len(), 2);
    }
}
