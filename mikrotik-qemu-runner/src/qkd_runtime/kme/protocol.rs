// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned ETSI QKD 014 operations and nonsecret request evidence.

use form_urlencoded::parse;
use hyper::Method;
use hyper::StatusCode;
use hyper::Uri;
use serde::Deserialize;
use serde_json::Value;
use serde_json::json;

use super::keys::Bank;

/// Operations supported for the one owned peer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::qkd_runtime) enum Operation {
    /// Report capabilities.
    Status,
    /// Deliver new keys.
    Deliver,
    /// Retrieve previously issued keys.
    Lookup,
}

/// Only recorded after chain validation and exact guest certificate verification.
#[derive(Clone)]
pub(in crate::qkd_runtime) struct Event {
    /// HTTP verb observed by the server.
    pub(in crate::qkd_runtime) method: Method,
    /// Validated endpoint.
    pub(in crate::qkd_runtime) operation: Operation,
    /// Number of keys requested.
    pub(in crate::qkd_runtime) number: usize,
    /// Requested key size in bits.
    pub(in crate::qkd_runtime) size: usize,
    /// Number of additional owned peers.
    pub(in crate::qkd_runtime) additional_sae_count: usize,
}

/// A lookup entry in the JSON body.
#[derive(Deserialize)]
struct Identifier {
    /// Fixture key ID.
    #[serde(rename = "key_ID")]
    id: String,
}

/// The body takes precedence over URL parameters, including repeated lookup IDs.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Parameters {
    /// Requested delivery count, if supplied.
    #[serde(deserialize_with = "integer")]
    number: Option<usize>,
    /// Requested bit length, if supplied.
    #[serde(deserialize_with = "integer")]
    size: Option<usize>,
    /// Optional additional peer.
    #[serde(rename = "additional_slave_SAE_IDs")]
    additional: Vec<String>,
    /// Explicit lookup batch.
    #[serde(rename = "key_IDs")]
    ids: Vec<Identifier>,
}

/// An omitted bound has a default, but an explicit null is invalid.
fn integer<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<usize>, D::Error> {
    usize::deserialize(input).map(Some)
}

/// Shared state for one guest, updated synchronously between network operations.
#[derive(Default)]
pub(super) struct State {
    /// Private data for delivery and subsequent lookup.
    bank: Bank,
    /// Only authenticated metadata is available to audit assertions.
    pub(super) events: Vec<Event>,
}

/// A rejected request never echoes its contents.
pub(super) type Rejection = (StatusCode, &'static str);
/// Generic parsing failure.
pub(super) const INVALID: Rejection = (StatusCode::BAD_REQUEST, "invalid owned KME request");

impl State {
    /// Process a single bounded request from the authenticated SAE.
    pub(super) fn respond(&mut self, method: Method, uri: &Uri, bytes: &[u8]) -> Result<Value, Rejection> {
        if !matches!(method, Method::GET | Method::POST) {
            return Err((StatusCode::NOT_IMPLEMENTED, "unsupported method"));
        }
        let operation = match uri.path() {
            "/api/v1/keys/audit-owned-peer-sae/status" => Operation::Status,
            "/api/v1/keys/audit-owned-peer-sae/enc_keys" => Operation::Deliver,
            "/api/v1/keys/audit-owned-peer-sae/dec_keys" => Operation::Lookup,
            _ => return Err((StatusCode::NOT_FOUND, "unknown owned endpoint")),
        };
        let params = if bytes.is_empty() {
            Parameters::default()
        } else {
            // Serde also accepts positional sequences for structs. Only objects are valid here.
            if !bytes.trim_ascii_start().starts_with(b"{") {
                return Err(INVALID);
            }
            serde_json::from_slice(bytes).map_err(|_| INVALID)?
        };
        if !params.additional.is_empty() && params.additional != ["audit-owned-additional-sae"] {
            return Err(INVALID);
        }
        let mut number = params.number;
        let mut size = params.size;
        let mut ids = Vec::new();
        for (field, value) in parse(uri.query().unwrap_or_default().as_bytes()).filter(|(_, v)| !v.is_empty()) {
            match field.as_ref() {
                "number" if number.is_none() => number = Some(value.parse().map_err(|_| INVALID)?),
                "size" if size.is_none() => size = Some(value.parse().map_err(|_| INVALID)?),
                "key_ID" if params.ids.is_empty() => ids.push(value.into_owned()),
                _ => {}
            }
        }
        ids.extend(params.ids.into_iter().map(|entry| entry.id));
        let number = number.unwrap_or(1);
        let size = size.unwrap_or(2048);
        self.events.push(Event {
            method,
            operation,
            number,
            size,
            additional_sae_count: params.additional.len(),
        });
        let keys = match operation {
            Operation::Status => {
                return Ok(json!({
                    "source_KME_ID": "audit-owned-kme", "target_KME_ID": "audit-owned-peer-kme",
                    "master_SAE_ID": "audit-owned-sae", "slave_SAE_ID": "audit-owned-peer-sae",
                    "key_size": 2048, "stored_key_count": 128, "max_key_count": 128,
                    "max_key_per_request": 16, "max_key_size": 4096, "min_key_size": 64, "max_SAE_ID_count": 4
                }));
            }
            Operation::Deliver => {
                if !(1..=16).contains(&number) || !(64..=4096).contains(&size) || !size.is_multiple_of(8) {
                    return Err(INVALID);
                }
                (0..number).map(|_| self.bank.issue(size)).collect()
            }
            Operation::Lookup => self
                .bank
                .lookup(&ids)
                .ok_or((StatusCode::BAD_REQUEST, "owned key identifier missing"))?,
        };
        Ok(json!({"keys": keys}))
    }
}
