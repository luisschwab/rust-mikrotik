// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/proxy/inserts/print`, `/ip/proxy/lookups/print`, `/ip/proxy/refreshes/print`.

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/ip/proxy/inserts/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpProxyInserts {
    /// `RouterOS` `denied` field.
    #[serde(rename = "denied", deserialize_with = "crate::optional_from_str")]
    pub denied: Option<u64>,
    /// `RouterOS` `errors` field.
    #[serde(rename = "errors", deserialize_with = "crate::optional_from_str")]
    pub errors: Option<u64>,
    /// `RouterOS` `no-memory` field.
    #[serde(rename = "no-memory", deserialize_with = "crate::optional_from_str")]
    pub no_memory: Option<u64>,
    /// `RouterOS` `successes` field.
    #[serde(rename = "successes", deserialize_with = "crate::optional_from_str")]
    pub successes: Option<u64>,
    /// `RouterOS` `too-large` field.
    #[serde(rename = "too-large", deserialize_with = "crate::optional_from_str")]
    pub too_large: Option<u64>,
}

/// Response row from `/ip/proxy/lookups/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpProxyLookups {
    /// `RouterOS` `denied` field.
    #[serde(rename = "denied", deserialize_with = "crate::optional_from_str")]
    pub denied: Option<u64>,
    /// `RouterOS` `expired` field.
    #[serde(rename = "expired", deserialize_with = "crate::optional_from_str")]
    pub expired: Option<u64>,
    /// `RouterOS` `no-expiration-info` field.
    #[serde(rename = "no-expiration-info", deserialize_with = "crate::optional_from_str")]
    pub no_expiration_info: Option<u64>,
    /// `RouterOS` `non-cacheable` field.
    #[serde(rename = "non-cacheable", deserialize_with = "crate::optional_from_str")]
    pub non_cacheable: Option<u64>,
    /// `RouterOS` `not-found` field.
    #[serde(rename = "not-found", deserialize_with = "crate::optional_from_str")]
    pub not_found: Option<u64>,
    /// `RouterOS` `successes` field.
    #[serde(rename = "successes", deserialize_with = "crate::optional_from_str")]
    pub successes: Option<u64>,
}

/// Response row from `/ip/proxy/refreshes/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpProxyRefreshes {
    /// `RouterOS` `config-max-fresh` field.
    #[serde(rename = "config-max-fresh", deserialize_with = "crate::optional_from_str")]
    pub config_max_fresh: Option<u64>,
    /// `RouterOS` `expired` field.
    #[serde(rename = "expired", deserialize_with = "crate::optional_from_str")]
    pub expired: Option<u64>,
    /// `RouterOS` `heuristic` field.
    #[serde(rename = "heuristic", deserialize_with = "crate::optional_from_str")]
    pub heuristic: Option<u64>,
    /// `RouterOS` `other` field.
    #[serde(rename = "other", deserialize_with = "crate::optional_from_str")]
    pub other: Option<u64>,
    /// `RouterOS` `request-max-age` field.
    #[serde(rename = "request-max-age", deserialize_with = "crate::optional_from_str")]
    pub request_max_age: Option<u64>,
    /// `RouterOS` `response-max-age` field.
    #[serde(rename = "response-max-age", deserialize_with = "crate::optional_from_str")]
    pub response_max_age: Option<u64>,
    /// `RouterOS` `url-requests` field.
    #[serde(rename = "url-requests", deserialize_with = "crate::optional_from_str")]
    pub url_requests: Option<u64>,
}
