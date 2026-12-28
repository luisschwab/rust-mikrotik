// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native replies are compared privately against deterministic owned KME material.

use hyper::Method;
use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::RawCallResult;
use mikrotik_types::api::ip::QkdCachedKey;
use mikrotik_types::api::ip::QkdKeysReply;
use mikrotik_types::api::ip::QkdReturnedKey;
use mikrotik_types::api::ip::QkdStatus;
use serde::de::DeserializeOwned;

use super::QkdTlsAudit;
use super::certificates::barrier;
use super::host::Host;
use super::settings;
use crate::Error;
use crate::Result;
use crate::owned_calls::assertion;
use crate::owned_calls::call;
use crate::qkd_runtime::kme::Operation;

/// Every status field, delivery key, lookup ID, and authenticated request is checked.
pub(super) async fn exercise(client: &Client, router: &str, host: &Host) -> Result<QkdTlsAudit> {
    let mut audit = QkdTlsAudit::default();
    let status = invoke(client, router, "/ip/ipsec/key/qkd/get-status", &[], &mut audit).await?;
    let actual: QkdStatus = singleton(router, "/ip/ipsec/key/qkd/get-status", &status)?;
    if actual != expected_status() {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/get-status",
            "complete KME status differs",
        ));
    }
    let raw = invoke(
        client,
        router,
        "/ip/ipsec/key/qkd/get-key",
        &[
            ("number", Some("2")),
            ("additional-sae-ids", Some("audit-owned-additional-sae")),
        ],
        &mut audit,
    )
    .await?;
    let keys = batch(router, "/ip/ipsec/key/qkd/get-key", &raw)?;
    if keys.len() != 2 {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/get-key",
            "owned bulk key count differs",
        ));
    }
    for key in &keys {
        check_material(router, "/ip/ipsec/key/qkd/get-key", &key.id, key.key.expose_secret())?;
    }
    let raw = invoke(client, router, "/ip/ipsec/key/qkd/get-key-cached", &[], &mut audit).await?;
    let cached: QkdCachedKey = singleton(router, "/ip/ipsec/key/qkd/get-key-cached", &raw)?;
    let id = cached.key_id.as_deref().ok_or_else(|| {
        assertion(
            router,
            "/ip/ipsec/key/qkd/get-key-cached",
            "cached key has no identifier",
        )
    })?;
    let material = cached
        .key
        .as_ref()
        .ok_or_else(|| assertion(router, "/ip/ipsec/key/qkd/get-key-cached", "cached key has no material"))?;
    check_material(router, "/ip/ipsec/key/qkd/get-key-cached", id, material.expose_secret())?;
    if keys.iter().any(|key| key.id == id) {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/get-key-cached",
            "cached key reused a previously delivered ID",
        ));
    }
    let identifiers = keys.iter().map(|key| key.id.as_str()).collect::<Vec<_>>().join(",");
    let raw = invoke(
        client,
        router,
        "/ip/ipsec/key/qkd/get-key-with-ids",
        &[("key-ids", Some(&identifiers))],
        &mut audit,
    )
    .await?;
    let found = batch(router, "/ip/ipsec/key/qkd/get-key-with-ids", &raw)?;
    if found.len() != keys.len() || !keys.iter().all(|key| found.contains(key)) {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/get-key-with-ids",
            "lookup did not return the exact owned IDs and private materials",
        ));
    }
    let requests = host.server.requests()?;
    if !requests
        .iter()
        .any(|r| r.method == Method::GET && r.operation == Operation::Status)
        || !requests.iter().any(|r| {
            r.method == Method::POST
                && r.operation == Operation::Deliver
                && r.number == 2
                && r.size == 256
                && r.additional_sae_count == 1
        })
        || !requests
            .iter()
            .any(|r| r.method == Method::POST && r.operation == Operation::Lookup)
    {
        return Err(assertion(
            router,
            "/ip/ipsec/key/qkd/get-key",
            "owned authenticated request ledger differs",
        ));
    }
    Ok(audit)
}

/// Repeated temporary busy responses remain bounded; all other failures are fatal.
async fn invoke(
    client: &Client,
    router: &str,
    command: &'static str,
    attrs: &[(&str, Option<&str>)],
    audit: &mut QkdTlsAudit,
) -> Result<RawCallResult> {
    let expected = settings::read(client, router).await?;
    if expected.enabled != Some(true) {
        return Err(assertion(router, command, "owned KME is not enabled"));
    }
    for attempt in 0..8 {
        match call(client, command, attrs).await {
            Ok(raw) => {
                if !raw.completion.is_empty() {
                    return Err(assertion(router, command, "native operation completion differs"));
                }
                audit.fields.insert(
                    command.into(),
                    raw.rows.iter().flat_map(|row| row.keys().cloned()).collect(),
                );
                return Ok(raw);
            }
            Err(error) if pending(&error, command) && attempt < 7 => {
                let mut row = settings::read(client, router).await?;
                row.cache_state = expected.cache_state;
                row.total_keys_received = expected.total_keys_received;
                if row != expected {
                    return Err(assertion(
                        router,
                        command,
                        "pending query lost its complete owned KME configuration",
                    ));
                }
                audit.pending_queries += 1;
                barrier(client, router, 3).await?;
            }
            Err(error) => return Err(error),
        }
    }
    Err(assertion(router, command, "owned query retry deadline exceeded"))
}

/// Exact command and native trap text distinguish busy from unrelated failures.
pub(super) fn pending(error: &Error, command: &str) -> bool {
    matches!(error, Error::Client(ClientError::Trap { command: path, message, .. })
        if path == command && message == "failure: Another query in progress")
}

/// Strict outer decoding and exact row count precede private payload interpretation.
pub(super) fn singleton<T: DeserializeOwned>(router: &str, command: &str, raw: &RawCallResult) -> Result<T> {
    let mut rows = Client::decode_rows::<T>(command, &raw.rows)?;
    if rows.len() != 1 {
        return Err(assertion(router, command, "native operation is not a single row"));
    }
    rows.pop()
        .ok_or_else(|| assertion(router, command, "native operation row disappeared"))
}

/// Inner envelope validation rejects unknown UUID syntax or malformed hexadecimal material.
pub(super) fn batch(router: &str, command: &str, raw: &RawCallResult) -> Result<Vec<QkdReturnedKey>> {
    let row: QkdKeysReply = singleton(router, command, raw)?;
    row.keys
        .ok_or_else(|| assertion(router, command, "native key batch missing"))?
        .decode_keys()
        .map_err(|_| assertion(router, command, "native private key batch syntax differs"))
}

/// The fixture bank uses index-derived bytes; errors never include identifiers or materials.
pub(super) fn check_material(router: &str, command: &str, id: &str, value: &str) -> Result<()> {
    let index = id
        .strip_prefix("00000000-0000-4000-8000-")
        .filter(|tail| tail.len() == 12)
        .and_then(|tail| u64::from_str_radix(tail, 16).ok())
        .filter(|index| *index > 0)
        .ok_or_else(|| assertion(router, command, "key is not from the owned KME bank"))?;
    let expected = format!("{:02x}", index % 256).repeat(32);
    if !value.eq_ignore_ascii_case(&expected) {
        return Err(assertion(
            router,
            command,
            "private key material or bit-to-byte length differs",
        ));
    }
    Ok(())
}

/// Expected complete capability response independent of the configured retrieval size.
pub(super) fn expected_status() -> QkdStatus {
    QkdStatus {
        source_kme_id: Some("audit-owned-kme".into()),
        target_kme_id: Some("audit-owned-peer-kme".into()),
        master_sae_id: Some("audit-owned-sae".into()),
        slave_sae_id: Some("audit-owned-peer-sae".into()),
        key_size: Some(2048),
        stored_key_count: Some(128),
        max_key_count: Some(128),
        max_key_per_request: Some(16),
        max_key_size: Some(4096),
        min_key_size: Some(64),
        max_sae_id_count: Some(4),
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn retry_requires_exact_native_busy_trap_and_command() {
        let command = "/ip/ipsec/key/qkd/get-key";
        let error = Error::Client(ClientError::Trap {
            command: command.into(),
            category: None,
            message: "failure: Another query in progress".into(),
        });
        assert!(pending(&error, command));
        assert!(!pending(&error, "/ip/ipsec/key/qkd/get-status"));
        assert!(!pending(
            &assertion("owned", command, "Another query in progress"),
            command
        ));
    }

    #[test]
    fn private_material_checks_bits_and_ownership_without_exposing_values() {
        let id = "00000000-0000-4000-8000-000000000001";
        assert!(check_material("owned", "get-key", id, &"01".repeat(32)).is_ok());
        let private = "02".repeat(32);
        let error = check_material("owned", "get-key", id, &private).unwrap_err();
        assert!(!format!("{error:?}").contains(&private));
        assert!(check_material("owned", "get-key", id, &"01".repeat(256)).is_err());
        assert!(check_material("owned", "get-key", "other-bank", &"01".repeat(32)).is_err());
    }
}
