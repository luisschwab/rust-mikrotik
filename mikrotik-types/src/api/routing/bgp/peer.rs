// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bgp/peer/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::BgpAddressFamily;
use crate::primitives::SensitiveString;
use crate::primitives::routing::BgpSessionState;
use crate::primitives::routing::BgpTtl;
use crate::primitives::system::RouterOsDuration;

/// Response row from `RouterOS` v6 `/routing/bgp/peer/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpPeer {
    /// Comment configured on the legacy BGP peer.
    pub comment: Option<String>,
    /// Delay before restarting a peer that exceeded its prefix limit, or `infinity`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_prefix_restart_time: Option<RouterOsDuration>,
    /// Maximum accepted prefix count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_prefix_limit: Option<u32>,

    /// Whether the peer supports four-byte AS numbers.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub as4_capability: Option<bool>,
    /// Whether the peer supports route refresh.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub refresh_capability: Option<bool>,
    /// Configured keepalive interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub keepalive_time: Option<RouterOsDuration>,
    /// Local address of the active session.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Remote BGP router ID.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_id: Option<IpAddr>,
    /// Hold time advertised by the remote peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_hold_time: Option<RouterOsDuration>,
    /// Current peer session state.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub state: Option<BgpSessionState>,
    /// Time since the session was established.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// Negotiated hold time.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub used_hold_time: Option<RouterOsDuration>,
    /// Negotiated keepalive interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub used_keepalive_time: Option<RouterOsDuration>,
    /// Prefix count for this peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix_count: Option<u64>,
    /// Updates received for this peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub updates_received: Option<u64>,
    /// Updates sent for this peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub updates_sent: Option<u64>,
    /// Withdrawn received for this peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub withdrawn_received: Option<u64>,
    /// Withdrawn sent for this peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub withdrawn_sent: Option<u64>,

    /// Legacy incoming routing filter chain.
    pub in_filter: Option<String>,
    /// Legacy outgoing routing filter chain.
    pub out_filter: Option<String>,
    /// BGP TCP authentication key; excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub tcp_md5_key: Option<SensitiveString>,
    /// Local address or interface used for the BGP connection.
    pub update_source: Option<String>,

    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Peer name.
    pub name: Option<String>,
    /// Remote peer address.
    #[serde(alias = "remote.address")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_address: Option<IpAddr>,
    /// Remote autonomous system number.
    #[serde(alias = "remote.as")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_as: Option<u32>,
    /// Whether this peer is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether this peer session is established.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub established: Option<bool>,
    /// Address families exchanged with this peer.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub address_families: Vec<BgpAddressFamily>,
    /// Whether the local AS replaces peer-path AS values.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub as_override: Option<bool>,
    /// Default-route origination policy.
    pub default_originate: Option<String>,
    /// BGP hold timer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hold_time: Option<RouterOsDuration>,
    /// Legacy BGP instance name.
    pub instance: Option<String>,
    /// Whether multihop BGP is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub multihop: Option<bool>,
    /// Nexthop selection policy.
    pub nexthop_choice: Option<String>,
    /// Whether the peer waits passively for a connection.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub passive: Option<bool>,
    /// Whether private AS numbers are removed from advertisements.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub remove_private_as: Option<bool>,
    /// Whether the peer operates as a route reflector.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub route_reflect: Option<bool>,
    /// IP hop limit for the BGP session.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ttl: Option<BgpTtl>,
    /// Whether Bidirectional Forwarding Detection is used.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_bfd: Option<bool>,
}
