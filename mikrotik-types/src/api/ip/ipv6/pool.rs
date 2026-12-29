// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ipv6/pool/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ipv6/pool/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6Pool {
    /// Legacy remaining pool lifetime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub expires_after: Option<RouterOsDuration>,
    /// Remaining preferred lifetime on v7 dynamic pools.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub preferred_lifetime: Option<RouterOsDuration>,
    /// Remaining valid lifetime on v7 dynamic pools.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub valid_lifetime: Option<RouterOsDuration>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Effective prefix selected by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub actual_prefix: Option<IpPrefix>,
    /// Whether `RouterOS` created this pool dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the pool is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Pool name.
    pub name: Option<String>,
    /// Configured IPv6 prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix: Option<IpPrefix>,
    /// Prefix length assigned from this pool.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix_length: Option<u8>,
}
