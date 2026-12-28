// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dns/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::interface::InterfaceName;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/dns/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Dns {
    /// Interfaces on which multicast DNS is repeated.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub mdns_repeat_ifaces: Vec<InterfaceName>,
    /// DNS-over-HTTPS URL; an explicit empty value disables this resolver.
    pub use_doh_server: Option<String>,
    #[serde(deserialize_with = "crate::comma_list")]
    /// DNS upstream servers configured on the router.
    pub servers: Vec<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Configured DNS cache size.
    pub cache_size: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// DNS cache space currently in use.
    pub cache_used: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum TTL retained in the DNS cache.
    pub cache_max_ttl: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Timeout for DNS-over-HTTPS requests.
    pub doh_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether remote DNS requests are accepted.
    pub allow_remote_requests: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether DNS-over-HTTPS certificates are verified.
    pub verify_doh_cert: Option<bool>,
    /// VRF name.
    pub vrf: Option<String>,
    /// Extra lifetime applied to DNS-derived address-list entries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address_list_extra_time: Option<RouterOsDuration>,
    /// Maximum concurrent DNS-over-HTTPS queries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub doh_max_concurrent_queries: Option<u32>,
    /// Maximum DNS-over-HTTPS server connections.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub doh_max_server_connections: Option<u32>,
    /// DNS servers learned dynamically by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list")]
    pub dynamic_servers: Vec<String>,
    /// Maximum concurrent DNS queries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_concurrent_queries: Option<u32>,
    /// Maximum concurrent TCP DNS sessions.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_concurrent_tcp_sessions: Option<u32>,
    /// Maximum accepted UDP DNS packet size.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_udp_packet_size: Option<u32>,
    /// Timeout for one DNS server query.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub query_server_timeout: Option<RouterOsDuration>,
    /// Total timeout for resolving one DNS query.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub query_total_timeout: Option<RouterOsDuration>,
}
