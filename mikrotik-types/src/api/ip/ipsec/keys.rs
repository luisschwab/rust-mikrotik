// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/ip/ipsec/key` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::CertificateReference;
use crate::primitives::SensitiveString;

/// Response row from `/ip/ipsec/key/qkd/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpIpsecKeyQkd {
    /// QKD service address and optional port in `RouterOS` wire syntax.
    #[serde(rename = "address")]
    pub address: Option<String>,
    /// Identity checked against the key management entity certificate.
    #[serde(rename = "kme-id")]
    pub kme_id: Option<String>,
    /// Peer secure application entity identifier.
    #[serde(rename = "peer-sae-id")]
    pub peer_sae_id: Option<String>,
    /// Maximum number of prefetched keys.
    #[serde(rename = "cache-size", deserialize_with = "crate::optional_from_str")]
    pub cache_size: Option<u64>,
    /// Number of keys currently available in the cache.
    #[serde(rename = "cache-state", deserialize_with = "crate::optional_from_str")]
    pub cache_state: Option<u64>,
    /// Selected SAE certificate or the native unassigned-ID sentinel.
    #[serde(rename = "certificate")]
    pub certificate: Option<CertificateReference>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// Requested key length in bits, verified against native KME REST requests.
    #[serde(rename = "key-size", deserialize_with = "crate::optional_from_str")]
    pub key_size: Option<u64>,
    /// Cumulative number of received keys.
    #[serde(rename = "total-keys-received", deserialize_with = "crate::optional_from_str")]
    pub total_keys_received: Option<u64>,
}

/// Response row from `/ip/ipsec/key/rsa/print` (v7) or `/ip/ipsec/key/print` (v6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecRsaKey {
    /// Internal row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Stored key name.
    pub name: Option<String>,
    /// Modulus size in bits.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub key_size: Option<u16>,
    /// Whether private material is stored; this field is a public presence flag.
    #[serde(rename = "private-key", deserialize_with = "crate::optional_bool")]
    pub has_private_key: Option<bool>,
    /// Whether this is an RSA key.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub rsa: Option<bool>,
}

/// Response row from `/ip/ipsec/key/psk/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecPskKey {
    /// Internal row identifier, distinct from the protocol's key identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub row_id: Option<RouterOsId>,
    /// Protocol identifier negotiated with the configured peer.
    pub id: Option<String>,
    /// Associated peer name.
    pub peer: Option<String>,
    /// Hexadecimal key material as returned by `RouterOS`, omitted from public snapshots.
    #[serde(skip_serializing)]
    pub key: Option<SensitiveString>,
}
