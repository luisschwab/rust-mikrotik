// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/rpki/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// A `/routing/rpki/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingRpki {
    /// Relative preference among RPKI caches.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub preference: Option<u32>,
    /// Routing context used for the cache connection.
    pub vrf: Option<String>,
    /// Period between cache refresh requests, reported in seconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub refresh_interval: Option<RouterOsDuration>,
    /// Delay before retrying an unavailable cache, reported in seconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub retry_interval: Option<RouterOsDuration>,
    /// Maximum age of cached validation records, reported in seconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub expire_interval: Option<RouterOsDuration>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// RPKI cache address or host name.
    pub address: Option<String>,
    /// RPKI cache TCP port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// Cache group name.
    pub group: Option<String>,
    /// Whether this cache is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
