// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ipv6/settings/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::system::RouterOsDuration;

/// Response row from `/ipv6/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6Settings {
    /// Policy for accepting ICMP redirects.
    pub accept_redirects: Option<String>,
    /// Policy for accepting IPv6 router advertisements.
    pub accept_router_advertisements: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum neighbor entries allowed.
    pub max_neighbor_entries: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IPv6 forwarding and address handling are disabled.
    pub disable_ipv6: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IPv6 forwarding is enabled.
    pub forward: Option<bool>,
    /// Interfaces on which router advertisements are accepted.
    pub accept_router_advertisements_on: Option<String>,
    /// Whether IPv6 fast path forwarding is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_fast_path: Option<bool>,
    /// Whether automatic IPv6 link-local addressing is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disable_link_local_address: Option<bool>,
    /// Whether IPv6 fast path is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ipv6_fast_path_active: Option<bool>,
    /// Bytes forwarded through IPv6 fast path.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ipv6_fast_path_bytes: Option<u64>,
    /// Packets forwarded through IPv6 fast path.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ipv6_fast_path_packets: Option<u64>,
    /// Whether IPv6 `FastTrack` is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ipv6_fasttrack_active: Option<bool>,
    /// Bytes forwarded through IPv6 `FastTrack`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ipv6_fasttrack_bytes: Option<u64>,
    /// Packets forwarded through IPv6 `FastTrack`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ipv6_fasttrack_packets: Option<u64>,
    /// Minimum IPv6 neighbor-table allocation.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub min_neighbor_entries: Option<u32>,
    /// IPv6 multipath hashing policy.
    pub multipath_hash_policy: Option<String>,
    /// Soft maximum for IPv6 neighbor entries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub soft_max_neighbor_entries: Option<u32>,
    /// Interval between stale-neighbor checks.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub stale_neighbor_detect_interval: Option<RouterOsDuration>,
    /// Time before an IPv6 neighbor becomes stale.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub stale_neighbor_timeout: Option<RouterOsDuration>,
}
