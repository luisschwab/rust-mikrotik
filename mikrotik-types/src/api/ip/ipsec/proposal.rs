// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/proposal/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/ipsec/proposal/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecProposal {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this `IPsec` proposal.
    pub name: Option<String>,
    /// Authentication algorithms allowed by the `IPsec` proposal.
    pub auth_algorithms: Option<String>,
    /// Encryption algorithms allowed by the `IPsec` proposal.
    pub enc_algorithms: Option<String>,
    /// Perfect forward secrecy group used by the `IPsec` proposal.
    pub pfs_group: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Lifetime configured for this security association or proposal.
    pub lifetime: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
}
