// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/settings/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::system::RouterOsByteSize;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpSettings {
    /// Policy for accepting ICMP redirects.
    pub accept_redirects: Option<String>,
    /// Policy for accepting source-routed packets.
    pub accept_source_route: Option<String>,
    /// Reverse-path filtering mode.
    pub rp_filter: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Timeout used for learned ARP entries.
    pub arp_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// ICMP rate limit setting.
    pub icmp_rate_limit: Option<u32>,
    /// ICMP rate mask setting.
    pub icmp_rate_mask: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes forwarded through IPv4 fast path.
    pub ipv4_fast_path_bytes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets forwarded through IPv4 fast path.
    pub ipv4_fast_path_packets: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes forwarded through IPv4 `FastTrack`.
    pub ipv4_fasttrack_bytes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets forwarded through IPv4 `FastTrack`.
    pub ipv4_fasttrack_packets: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum neighbor entries allowed.
    pub max_neighbor_entries: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether fast path forwarding is allowed.
    pub allow_fast_path: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IPv4 forwarding is enabled.
    pub ip_forward: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IPv4 fast path is currently active.
    pub ipv4_fast_path_active: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IPv4 `FastTrack` is currently active.
    pub ipv4_fasttrack_active: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether secure ICMP redirects are accepted.
    pub secure_redirects: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether ICMP redirects are sent.
    pub send_redirects: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether TCP syncookies are enabled.
    pub tcp_syncookies: Option<bool>,
    /// Whether ICMP errors use the inbound interface address.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub icmp_errors_use_inbound_interface_address: Option<bool>,
    /// IPv4 fragment reassembly timeout.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ipv4_fragment_time: Option<RouterOsDuration>,
    /// High threshold for IPv4 fragment memory usage.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ipv4_high_fragment_thresh: Option<RouterOsByteSize>,
    /// IPv4 multipath hashing policy.
    pub ipv4_multipath_hash_policy: Option<String>,
    /// Whether the legacy IPv4 route cache is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub route_cache: Option<bool>,
    /// TCP timestamp policy, including modes such as `random-offset`.
    pub tcp_timestamps: Option<String>,
}
