// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dns/cache/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/dns/cache/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DnsCacheEntry {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this dns cache entry.
    pub name: Option<String>,
    /// DNS cache record payload.
    pub data: Option<String>,
    #[serde(rename = "type")]
    /// DNS record type stored in the cache entry.
    pub record_type: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Time-to-live remaining for the DNS cache entry.
    pub ttl: Option<RouterOsDuration>,
    #[serde(rename = "static", alias = "static-entry", deserialize_with = "crate::optional_bool")]
    /// Whether the DNS cache entry is static.
    pub static_entry: Option<bool>,
    /// Whether this cached answer represents a negative lookup.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub negative: Option<bool>,
}
