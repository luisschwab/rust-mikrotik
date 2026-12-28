// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/profile/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/ipsec/profile/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecProfile {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this `IPsec` profile.
    pub name: Option<String>,
    /// Diffie-Hellman groups allowed by the `IPsec` profile.
    pub dh_group: Option<String>,
    /// Encryption algorithms allowed by the `IPsec` profile.
    pub enc_algorithm: Option<String>,
    /// Hash algorithm used by the `IPsec` profile.
    pub hash_algorithm: Option<String>,
    /// `IPsec` proposal checking mode.
    pub proposal_check: Option<String>,
    /// Dead peer detection interval.
    pub dpd_interval: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Dead peer detection failures allowed before declaring a peer down.
    pub dpd_maximum_failures: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Lifetime configured for this security association or proposal.
    pub lifetime: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `IPsec` NAT traversal is enabled.
    pub nat_traversal: Option<bool>,
    /// Post-quantum pre-shared-key policy.
    pub ppk: Option<String>,
}
