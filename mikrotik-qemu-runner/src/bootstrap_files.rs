// SPDX-License-Identifier: MIT OR Apache-2.0

//! V6 file assertions retain binary contents instead of converting the whole directory to UTF-8.

use core::time::Duration;

use mikrotik_client::Client;
use tokio::time::Instant;
use tokio::time::sleep;
use tokio::time::timeout_at;

use crate::BootstrapResponseAudit;
use crate::Error;
use crate::ResponseExpectation;
use crate::Result;
use crate::bootstrap_response::capture_binary_files;

/// Reuse the executed binary rows for strict decoding and selected literal postconditions.
pub(super) async fn execute(
    client: &Client,
    router: &str,
    attributes: &[(&str, Option<&str>)],
    expectation: Option<&ResponseExpectation>,
) -> Result<Option<BootstrapResponseAudit>> {
    let attributes = attributes
        .iter()
        .map(|(field, value)| (*field, value.map(str::as_bytes)))
        .collect::<Vec<_>>();
    let deadline =
        Instant::now() + Duration::from_secs(expectation.map_or(10, |expected| u64::from(expected.within_seconds)));
    let mut response = client.call_binary("/file/print", &attributes).await?;
    loop {
        if !response.completion.is_empty() {
            return Err(Error::Assertion {
                router: router.into(),
                command: "/file/print".into(),
                message: "file print returned unexpected scalar completion attributes".into(),
            });
        }
        let audit = capture_binary_files(&response.rows)?;
        let Some(expectation) = expectation else {
            return Ok(audit);
        };
        let failure = match expectation.check_binary(router, "/file/print", &response.rows) {
            Ok(()) => return Ok(audit),
            Err(error) => error,
        };
        if Instant::now() >= deadline {
            return Err(failure);
        }
        sleep(Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now()))).await;
        response = match timeout_at(deadline, client.call_binary("/file/print", &attributes)).await {
            Ok(result) => result?,
            Err(_) => return Err(failure),
        };
    }
}
