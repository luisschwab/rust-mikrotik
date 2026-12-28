// SPDX-License-Identifier: MIT OR Apache-2.0

//! QKD key-management operation replies; credential material is never public metadata.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::SensitiveString;

/// KME capability and inventory reply from `/ip/ipsec/key/qkd/get-status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct QkdStatus {
    /// Identity of the responding key-management entity.
    pub source_kme_id: Option<String>,
    /// Identity of the peer key-management entity.
    pub target_kme_id: Option<String>,
    /// Identity of the requesting secure application entity.
    pub master_sae_id: Option<String>,
    /// Identity of the peer secure application entity.
    pub slave_sae_id: Option<String>,
    /// Default key size in bits advertised by the KME.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub key_size: Option<u64>,
    /// Number of available KME keys.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub stored_key_count: Option<u64>,
    /// Maximum KME key inventory.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_key_count: Option<u64>,
    /// Maximum number of keys per retrieval request.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_key_per_request: Option<u64>,
    /// Maximum supported key size in bits.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_key_size: Option<u64>,
    /// Minimum supported key size in bits.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub min_key_size: Option<u64>,
    /// Maximum number of additional secure application entities.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_sae_id_count: Option<u64>,
}

/// One consumed cached key from `/ip/ipsec/key/qkd/get-key-cached`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct QkdCachedKey {
    /// KME protocol key identifier; this is not a `RouterOS` internal row ID.
    pub key_id: Option<String>,
    /// Returned key material, excluded from public serialized replies.
    #[serde(skip_serializing)]
    pub key: Option<SensitiveString>,
}

/// Serialized native key batch from `get-key` or `get-key-with-ids`.
///
/// `RouterOS` returns comma-separated `identifier: hexadecimal-material` pairs,
/// rather than the JSON envelope exchanged with the KME. The wire envelope stays
/// private; [`Self::decode_keys`] exposes its structured contents explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct QkdKeyBatch(SensitiveString);

/// One key in a native QKD batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QkdReturnedKey {
    /// UUID supplied by the KME, distinct from an internal API row ID.
    pub id: String,
    /// Hexadecimal credential material; omitted from public serialization.
    #[serde(skip_serializing)]
    pub key: SensitiveString,
}

/// Value-free failure to decode a native QKD batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QkdKeyBatchError;

impl fmt::Display for QkdKeyBatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid QKD key batch")
    }
}

impl core::error::Error for QkdKeyBatchError {}

impl QkdKeyBatch {
    /// Decode UUID/hexadecimal pairs without putting credential text in errors.
    ///
    /// # Errors
    /// Returns a value-free error for missing delimiters, malformed UUIDs or
    /// hexadecimal material, empty batches, or duplicate key identifiers.
    pub fn decode_keys(&self) -> Result<Vec<QkdReturnedKey>, QkdKeyBatchError> {
        let mut keys: Vec<QkdReturnedKey> = Vec::new();
        for item in self.0.expose_secret().split(',') {
            let (id, key) = item.split_once(": ").ok_or(QkdKeyBatchError)?;
            if !uuid(id)
                || key.is_empty()
                || key.len() % 2 != 0
                || !key.bytes().all(|byte| byte.is_ascii_hexdigit())
                || keys.iter().any(|existing| existing.id.eq_ignore_ascii_case(id))
            {
                return Err(QkdKeyBatchError);
            }
            keys.push(QkdReturnedKey {
                id: id.into(),
                key: SensitiveString::new(key.into()),
            });
        }
        Ok(keys)
    }
}

/// UUID syntax from ETSI QKD 014; do not confuse protocol IDs with `RouterOS` IDs.
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

/// Bulk retrieval response; its serialized key envelope is never public metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QkdKeysReply {
    /// Native private key batch, with explicit structured decoding available.
    #[serde(skip_serializing)]
    pub keys: Option<QkdKeyBatch>,
}
