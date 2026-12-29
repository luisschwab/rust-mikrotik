// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compare exact private key batches against a mutually authenticated owned KME.

use hyper::Method;
use mikrotik_client::Client;
use mikrotik_client::RawCallResult;
use mikrotik_types::api::ip::QkdKeysReply;
use mikrotik_types::api::ip::QkdStatus;
use mikrotik_types::api::system::SystemKeymatProvider;

use super::super::QkdCommandFailure;
use super::super::QkdTlsAudit;
use super::super::certificates::barrier;
use super::super::host::Host;
use super::super::operations::batch;
use super::super::operations::check_material;
use super::super::operations::expected_status;
use super::super::operations::pending;
use super::super::operations::singleton;
use super::PRINT;
use super::QkdProviderObserver;
use super::owned;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::owned_calls::read;
use crate::qkd_runtime::kme::Operation;

/// Each operation keeps its own failure; lookup uses keys already owned by the fixture bank.
pub(super) async fn exercise(
    client: &Client,
    router: &str,
    host: &Host,
    id: &str,
    observer: &mut QkdProviderObserver<'_>,
) -> Result<QkdTlsAudit> {
    let mut audit = QkdTlsAudit::default();
    if let Err(error) = status(client, router, id, &mut audit, observer).await {
        audit
            .endpoint_failures
            .push(QkdCommandFailure { command: STATUS, error });
    }
    if let Err(error) = delivery(client, router, host, id, &mut audit, observer).await {
        audit.endpoint_failures.push(QkdCommandFailure {
            command: DELIVERY,
            error,
        });
    }
    if let Err(error) = lookup(client, router, host, id, &mut audit, observer).await {
        audit
            .endpoint_failures
            .push(QkdCommandFailure { command: LOOKUP, error });
    }
    // Failed replies may have recorded field names before semantic validation.
    for failure in &audit.endpoint_failures {
        audit.fields.remove(failure.command);
    }
    Ok(audit)
}

/// Native command paths are fixed independently of the provider's actual ID.
const STATUS: &str = "/system/keymat-provider/qkd-get-status";
/// Deliver a fresh owned batch from the provider.
const DELIVERY: &str = "/system/keymat-provider/qkd-get-key";
/// Retrieve the exact keys already seeded in the private KME bank.
const LOOKUP: &str = "/system/keymat-provider/qkd-get-key-with-ids";

/// Require all returned status fields, rather than an accepted empty acknowledgement.
async fn status(
    client: &Client,
    router: &str,
    id: &str,
    audit: &mut QkdTlsAudit,
    observer: &mut QkdProviderObserver<'_>,
) -> Result<()> {
    let raw = invoke(client, router, STATUS, &[("numbers", Some(id))], audit, observer).await?;
    let status: QkdStatus = singleton(router, STATUS, &raw)?;
    if status != expected_status() {
        return Err(assertion(router, STATUS, "complete owned KME status differs"));
    }
    Ok(())
}

/// Two distinct returned IDs and exact private material must match a successful authenticated request.
async fn delivery(
    client: &Client,
    router: &str,
    host: &Host,
    id: &str,
    audit: &mut QkdTlsAudit,
    observer: &mut QkdProviderObserver<'_>,
) -> Result<()> {
    let raw = invoke(
        client,
        router,
        DELIVERY,
        &[
            ("numbers", Some(id)),
            ("number", Some("2")),
            ("additional-sae-ids", Some("audit-owned-additional-sae")),
        ],
        audit,
        observer,
    )
    .await?;
    let keys = batch(router, DELIVERY, &raw)?;
    if keys.len() != 2 || keys[0].id == keys[1].id {
        return Err(assertion(
            router,
            DELIVERY,
            "owned delivery count or independent IDs differ",
        ));
    }
    for key in &keys {
        check_material(router, DELIVERY, &key.id, key.key.expose_secret())?;
    }
    let requests = host.server.requests()?;
    if !requests.iter().any(|r| {
        r.method == Method::POST
            && r.operation == Operation::Deliver
            && r.number == 2
            && r.size == 256
            && r.additional_sae_count == 1
    }) {
        return Err(assertion(router, DELIVERY, "authenticated delivery request differs"));
    }
    Ok(())
}

/// The fresh fixture bank seeds these IDs so status or delivery failures cannot prevent lookup.
async fn lookup(
    client: &Client,
    router: &str,
    host: &Host,
    id: &str,
    audit: &mut QkdTlsAudit,
    observer: &mut QkdProviderObserver<'_>,
) -> Result<()> {
    let identifiers = [
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
    ];
    let ids = identifiers.join(",");
    let raw = invoke(
        client,
        router,
        LOOKUP,
        &[("numbers", Some(id)), ("key-ids", Some(&ids))],
        audit,
        observer,
    )
    .await?;
    let keys = batch(router, LOOKUP, &raw)?;
    if keys.len() != 2 || !identifiers.iter().all(|id| keys.iter().any(|key| key.id == *id)) {
        return Err(assertion(
            router,
            LOOKUP,
            "lookup did not return the exact owned bank IDs",
        ));
    }
    for key in &keys {
        check_material(router, LOOKUP, &key.id, key.key.expose_secret())?;
    }
    let requests = host.server.requests()?;
    if !requests
        .iter()
        .any(|r| r.method == Method::POST && r.operation == Operation::Lookup)
    {
        return Err(assertion(router, LOOKUP, "authenticated native lookup request differs"));
    }
    Ok(())
}

/// Retry only an exact busy trap while preserving the complete owned configuration.
async fn invoke(
    client: &Client,
    router: &str,
    path: &'static str,
    attrs: &[(&str, Option<&str>)],
    audit: &mut QkdTlsAudit,
    observer: &mut QkdProviderObserver<'_>,
) -> Result<RawCallResult> {
    let rows = read::<SystemKeymatProvider>(client, PRINT).await?.0;
    let mut expected = owned(router, &rows)?.clone();
    if expected.disabled != Some(false) {
        return Err(assertion(router, path, "owned provider is not enabled"));
    }
    for attempt in 0..8 {
        match call(client, path, attrs).await {
            Ok(raw) => {
                if !raw.completion.is_empty() {
                    return Err(assertion(router, path, "unexpected native completion fields"));
                }
                if path.ends_with("qkd-get-status") {
                    Client::decode_rows::<QkdStatus>(path, &raw.rows)?;
                } else {
                    Client::decode_rows::<QkdKeysReply>(path, &raw.rows)?;
                }
                observer(path, &raw.rows)?;
                audit.fields.insert(
                    path.into(),
                    raw.rows.iter().flat_map(|row| row.keys().cloned()).collect(),
                );
                return Ok(raw);
            }
            Err(error) if pending(&error, path) && attempt < 7 => {
                let rows = read::<SystemKeymatProvider>(client, PRINT).await?.0;
                let actual = owned(router, &rows)?.clone();
                if !valid_progress(&expected, &actual) {
                    return Err(assertion(
                        router,
                        path,
                        "pending query changed complete owned configuration",
                    ));
                }
                expected = actual;
                audit.pending_queries += 1;
                barrier(client, router, 3).await?;
            }
            Err(error) => return Err(error),
        }
    }
    Err(assertion(router, path, "owned provider query retry deadline exceeded"))
}

/// Query counters may advance without exceeding capacity or changing provider configuration.
fn valid_progress(before: &SystemKeymatProvider, after: &SystemKeymatProvider) -> bool {
    if after
        .qkd_cache_state
        .zip(after.qkd_cache_size)
        .is_some_and(|(used, capacity)| used > capacity)
        || before.qkd_cache_state.is_some() && after.qkd_cache_state.is_none()
        || before
            .qkd_total_keys_received
            .is_some_and(|total| after.qkd_total_keys_received.is_none_or(|next| next < total))
    {
        return false;
    }
    let mut after = after.clone();
    after.qkd_cache_state = before.qkd_cache_state;
    after.qkd_total_keys_received = before.qkd_total_keys_received;
    &after == before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_progress_rejects_counter_regression_overflow_and_configuration_changes() {
        let before = SystemKeymatProvider {
            qkd_cache_size: Some(2),
            qkd_cache_state: Some(0),
            qkd_total_keys_received: Some(4),
            disabled: Some(false),
            ..SystemKeymatProvider::default()
        };
        let mut after = before.clone();
        after.qkd_cache_state = Some(2);
        after.qkd_total_keys_received = Some(6);
        assert!(valid_progress(&before, &after));
        after.qkd_total_keys_received = Some(3);
        assert!(!valid_progress(&before, &after));
        after.qkd_total_keys_received = Some(6);
        after.qkd_cache_state = Some(3);
        assert!(!valid_progress(&before, &after));
        after.qkd_cache_state = None;
        assert!(!valid_progress(&before, &after));
        after.qkd_cache_state = Some(2);
        after.disabled = Some(true);
        assert!(!valid_progress(&before, &after));
    }
}
