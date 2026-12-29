// SPDX-License-Identifier: MIT OR Apache-2.0

//! Finite strict calls shared by owned software regression fixtures.

use core::future::Future;
use core::time::Duration;
use std::collections::BTreeSet;

use mikrotik_client::BinaryCallResult;
use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::RawCallResult;
use mikrotik_types::api::service::File;
use serde::de::DeserializeOwned;
use tokio::time::timeout;

use crate::Error;
use crate::Result;

/// Bound readbacks and mutations independently of a fixture's total duration.
const DEADLINE: Duration = Duration::from_secs(10);

/// Preserve exact command context for transport, trap, decoding, and timeout failures.
pub(super) async fn call(
    client: &Client,
    command: &'static str,
    attributes: &[(&str, Option<&str>)],
) -> Result<RawCallResult> {
    bounded(command, DEADLINE, client.call_with_completion(command, attributes)).await
}

/// Send binary attributes without converting opaque file or script data to text.
pub(super) async fn call_binary(
    client: &Client,
    command: &'static str,
    attributes: &[(&str, Option<&[u8]>)],
) -> Result<BinaryCallResult> {
    bounded(command, DEADLINE, client.call_binary(command, attributes)).await
}

/// Strict typed binary printing retains contents rather than losing non-UTF-8 values.
pub(super) async fn read_files(client: &Client) -> Result<Vec<File>> {
    let result = call_binary(client, "/file/print", &[]).await?;
    Ok(Client::decode_binary_rows("/file/print", &result.rows)?)
}

/// Keep the exact command and the fixture-specific deadline on timeout.
pub(super) async fn bounded<T>(
    command: &'static str,
    duration: Duration,
    request: impl Future<Output = core::result::Result<T, ClientError>>,
) -> Result<T> {
    timeout(duration, request)
        .await
        .map_err(|_| {
            Error::Client(ClientError::Timeout {
                operation: command,
                duration,
            })
        })?
        .map_err(Error::Client)
}

/// Retain observed field names only after every raw row decodes strictly.
pub(super) async fn read<T: DeserializeOwned>(
    client: &Client,
    command: &'static str,
) -> Result<(Vec<T>, BTreeSet<String>)> {
    let raw = call(client, command, &[]).await?;
    let typed = Client::decode_rows(command, &raw.rows)?;
    let fields = raw.rows.iter().flat_map(|row| row.keys().cloned()).collect();
    Ok((typed, fields))
}

/// Assertions describe the failure without retaining private response contents.
pub(super) fn assertion(router: &str, command: &str, message: &str) -> Error {
    Error::Assertion {
        router: router.into(),
        command: command.into(),
        message: message.into(),
    }
}

/// Independent cleanup failures cannot erase the original exercise failure.
pub(super) fn finish<T>(router: &str, exercise: Result<T>, cleanup: Result<()>) -> Result<T> {
    match (exercise, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(first), Err(second)) => Err(Error::FixtureFailures {
            router: router.into(),
            failures: vec![first, second],
        }),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}
