// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/keymat-provider/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::HkdfHash;
use crate::primitives::KeymatProviderKind;
use crate::primitives::SensitiveString;

/// Response row from `/system/keymat-provider/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemKeymatProvider {
    /// HKDF input secret, excluded from public snapshots.
    #[serde(rename = "hkdf-secret", skip_serializing)]
    pub hkdf_secret: Option<SensitiveString>,
    /// QKD service address and optional port.
    #[serde(rename = "qkd-address")]
    pub qkd_address: Option<String>,
    /// Expected key management entity certificate identity.
    #[serde(rename = "qkd-kme-id")]
    pub qkd_kme_id: Option<String>,
    /// Peer secure application entity identifier.
    #[serde(rename = "qkd-peer-sae-id")]
    pub qkd_peer_sae_id: Option<String>,
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `hkdf-hash` field.
    #[serde(rename = "hkdf-hash", deserialize_with = "crate::optional_from_str")]
    pub hkdf_hash: Option<HkdfHash>,
    /// `RouterOS` `key-size` field.
    #[serde(rename = "key-size", deserialize_with = "crate::optional_from_str")]
    pub key_size: Option<u16>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `qkd-cache-size` field.
    #[serde(rename = "qkd-cache-size", deserialize_with = "crate::optional_from_str")]
    pub qkd_cache_size: Option<u64>,
    /// Available unused keys currently buffered by the provider.
    #[serde(rename = "qkd-cache-state", deserialize_with = "crate::optional_from_str")]
    pub qkd_cache_state: Option<u64>,
    /// Cumulative keys received from the provider's KME.
    #[serde(rename = "qkd-total-keys-received", deserialize_with = "crate::optional_from_str")]
    pub qkd_total_keys_received: Option<u64>,
    /// `RouterOS` `qkd-certificate` field.
    #[serde(rename = "qkd-certificate")]
    pub qkd_certificate: Option<String>,
    /// `RouterOS` `type` field.
    #[serde(rename = "type", deserialize_with = "crate::optional_from_str")]
    pub row_type: Option<KeymatProviderKind>,
}
