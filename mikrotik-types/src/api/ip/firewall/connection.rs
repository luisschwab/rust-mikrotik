// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/firewall/connection/print`, `/ip/firewall/connection/tracking/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpEndpointAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/firewall/connection/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct FirewallConnection {
    /// Icmp code reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub icmp_code: Option<u8>,
    /// Icmp id reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub icmp_id: Option<u16>,
    /// Icmp type reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub icmp_type: Option<u8>,
    /// Connection type reported by `RouterOS`.
    pub connection_type: Option<String>,
    /// Connection mark reported by `RouterOS`.
    pub connection_mark: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Protocol value.
    pub protocol: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Source address or source address matcher.
    pub src_address: Option<IpEndpointAddress>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Destination address or destination address matcher.
    pub dst_address: Option<IpEndpointAddress>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Reply source address.
    pub reply_src_address: Option<IpEndpointAddress>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Reply destination address.
    pub reply_dst_address: Option<IpEndpointAddress>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout remaining for the firewall connection.
    pub timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes sent in the original connection direction.
    pub orig_bytes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes sent in the reply connection direction.
    pub repl_bytes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets sent in the original connection direction.
    pub orig_packets: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets sent in the reply connection direction.
    pub repl_packets: Option<u64>,
    /// TCP state tracked for the connection.
    pub tcp_state: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether connection tracking considers the connection assured.
    pub assured: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether connection tracking has confirmed the connection.
    pub confirmed: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether connection tracking has seen reply traffic.
    #[serde(alias = "seen reply")]
    pub seen_reply: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether source NAT has been applied.
    pub srcnat: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether destination NAT has been applied.
    pub dstnat: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `FastTrack` is active for the connection.
    pub fasttrack: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether hardware offload is active for the connection.
    pub hw_offload: Option<bool>,
    /// Original-direction source port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub src_port: Option<u16>,
    /// Original-direction destination port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_port: Option<u16>,
    /// Reply-direction source port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reply_src_port: Option<u16>,
    /// Reply-direction destination port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reply_dst_port: Option<u16>,
    /// GRE key associated with the connection.
    pub gre_key: Option<String>,
    /// Original-direction `FastTrack` byte counter.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub orig_fasttrack_bytes: Option<u64>,
    /// Original-direction `FastTrack` packet counter.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub orig_fasttrack_packets: Option<u64>,
    /// Reply-direction `FastTrack` byte counter.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub repl_fasttrack_bytes: Option<u64>,
    /// Reply-direction `FastTrack` packet counter.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub repl_fasttrack_packets: Option<u64>,
    /// Current original-direction traffic rate.
    pub orig_rate: Option<String>,
    /// Current reply-direction traffic rate.
    pub repl_rate: Option<String>,
    /// Whether the tracked connection is being destroyed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dying: Option<bool>,
    /// Whether connection tracking expected this connection.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub expected: Option<bool>,
    /// Whether an application-layer helper is used.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub uses_helper: Option<bool>,
}

/// Response row from `/ip/firewall/connection/tracking/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct FirewallConnectionTracking {
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum connection tracking entries.
    pub max_entries: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Current number of connection tracking entries.
    pub total_entries: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Generic connection tracking timeout.
    pub generic_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// ICMP connection tracking timeout.
    pub icmp_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for established TCP connections.
    pub tcp_established_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for TCP syn-sent state.
    pub tcp_syn_sent_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for TCP syn-received state.
    pub tcp_syn_received_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for TCP fin-wait state.
    pub tcp_fin_wait_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for TCP close-wait state.
    pub tcp_close_wait_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for TCP last-ack state.
    pub tcp_last_ack_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for TCP time-wait state.
    pub tcp_time_wait_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for closed TCP connections.
    pub tcp_close_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for excessive TCP retransmits.
    pub tcp_max_retrans_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for unacknowledged TCP data.
    pub tcp_unacked_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for UDP packets.
    pub udp_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Connection tracking timeout for UDP streams.
    pub udp_stream_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IPv4 connection tracking is active.
    pub active_ipv4: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IPv6 connection tracking is active.
    pub active_ipv6: Option<bool>,
    /// Connection-tracking policy, including the `auto` mode.
    pub enabled: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether loose TCP connection tracking is enabled.
    pub loose_tcp_tracking: Option<bool>,
    /// Whether liberal TCP connection tracking is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub liberal_tcp_tracking: Option<bool>,
    /// Current IPv4 connection tracking entries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_ip4_entries: Option<u64>,
    /// Current IPv6 connection tracking entries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_ip6_entries: Option<u64>,
}
