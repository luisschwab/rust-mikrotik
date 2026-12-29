// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/proxy/print`, `/ip/proxy/inserts`, `/lookups`, `/refreshes`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::system::RouterOsByteSize;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/proxy/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpProxy {
    /// Administrator contact advertised by the proxy cache.
    pub cache_administrator: Option<String>,
    /// Filesystem path used for proxy cache storage.
    pub cache_path: Option<String>,
    /// Upstream proxy used as the parent proxy.
    pub parent_proxy: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// DSCP value applied to proxy cache hits.
    pub cache_hit_dscp: Option<u8>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum individual object size accepted by the proxy cache.
    pub max_cache_object_size: Option<RouterOsByteSize>,
    /// Maximum proxy cache size.
    pub max_cache_size: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum client connections allowed by the proxy.
    pub max_client_connections: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum freshness lifetime used by the proxy cache.
    pub max_fresh_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum upstream server connections allowed by the proxy.
    pub max_server_connections: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// TCP port used to contact the parent proxy.
    pub parent_proxy_port: Option<u16>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub port: Option<u16>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Source address or source address matcher.
    pub src_address: Option<IpAddr>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether proxy responses must be served from cache.
    pub always_from_cache: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether proxy requests are anonymized.
    pub anonymous: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether proxy cache data is written to disk.
    pub cache_on_disk: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the proxy serializes server connections.
    pub serialize_connections: Option<bool>,
}

/// Counter row shared by `/ip/proxy/inserts`, `/lookups`, and `/refreshes`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ProxyCounters {
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Proxy requests denied by policy.
    pub denied: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Proxy requests that failed with errors.
    pub errors: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Whether this user account or counter entry has expired.
    pub expired: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Proxy requests completed successfully.
    pub successes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Proxy URL requests processed.
    pub url_requests: Option<u64>,
}
