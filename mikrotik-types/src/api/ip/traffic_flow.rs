// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/traffic-flow/ipfix/print`, `/ip/traffic-flow/target/print`, `/ip/traffic-flow/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/traffic-flow/ipfix/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpTrafficFlowIpfix {
    /// `RouterOS` `bytes` field.
    #[serde(rename = "bytes", deserialize_with = "crate::optional_bool")]
    pub bytes: Option<bool>,
    /// `RouterOS` `dst-address` field.
    #[serde(rename = "dst-address", deserialize_with = "crate::optional_bool")]
    pub dst_address: Option<bool>,
    /// `RouterOS` `dst-address-mask` field.
    #[serde(rename = "dst-address-mask", deserialize_with = "crate::optional_bool")]
    pub dst_address_mask: Option<bool>,
    /// `RouterOS` `dst-mac-address` field.
    #[serde(rename = "dst-mac-address", deserialize_with = "crate::optional_bool")]
    pub dst_mac_address: Option<bool>,
    /// `RouterOS` `dst-port` field.
    #[serde(rename = "dst-port", deserialize_with = "crate::optional_bool")]
    pub dst_port: Option<bool>,
    /// `RouterOS` `first-forwarded` field.
    #[serde(rename = "first-forwarded", deserialize_with = "crate::optional_bool")]
    pub first_forwarded: Option<bool>,
    /// `RouterOS` `gateway` field.
    #[serde(rename = "gateway", deserialize_with = "crate::optional_bool")]
    pub gateway: Option<bool>,
    /// `RouterOS` `icmp-code` field.
    #[serde(rename = "icmp-code", deserialize_with = "crate::optional_bool")]
    pub icmp_code: Option<bool>,
    /// `RouterOS` `icmp-type` field.
    #[serde(rename = "icmp-type", deserialize_with = "crate::optional_bool")]
    pub icmp_type: Option<bool>,
    /// `RouterOS` `igmp-type` field.
    #[serde(rename = "igmp-type", deserialize_with = "crate::optional_bool")]
    pub igmp_type: Option<bool>,
    /// `RouterOS` `in-interface` field.
    #[serde(rename = "in-interface", deserialize_with = "crate::optional_bool")]
    pub in_interface: Option<bool>,
    /// `RouterOS` `ip-header-length` field.
    #[serde(rename = "ip-header-length", deserialize_with = "crate::optional_bool")]
    pub ip_header_length: Option<bool>,
    /// `RouterOS` `ip-total-length` field.
    #[serde(rename = "ip-total-length", deserialize_with = "crate::optional_bool")]
    pub ip_total_length: Option<bool>,
    /// `RouterOS` `ipv6-flow-label` field.
    #[serde(rename = "ipv6-flow-label", deserialize_with = "crate::optional_bool")]
    pub ipv6_flow_label: Option<bool>,
    /// `RouterOS` `is-multicast` field.
    #[serde(rename = "is-multicast", deserialize_with = "crate::optional_bool")]
    pub is_multicast: Option<bool>,
    /// `RouterOS` `last-forwarded` field.
    #[serde(rename = "last-forwarded", deserialize_with = "crate::optional_bool")]
    pub last_forwarded: Option<bool>,
    /// `RouterOS` `nat-dst-address` field.
    #[serde(rename = "nat-dst-address", deserialize_with = "crate::optional_bool")]
    pub nat_dst_address: Option<bool>,
    /// `RouterOS` `nat-dst-port` field.
    #[serde(rename = "nat-dst-port", deserialize_with = "crate::optional_bool")]
    pub nat_dst_port: Option<bool>,
    /// `RouterOS` `nat-events` field.
    #[serde(rename = "nat-events", deserialize_with = "crate::optional_bool")]
    pub nat_events: Option<bool>,
    /// `RouterOS` `nat-src-address` field.
    #[serde(rename = "nat-src-address", deserialize_with = "crate::optional_bool")]
    pub nat_src_address: Option<bool>,
    /// `RouterOS` `nat-src-port` field.
    #[serde(rename = "nat-src-port", deserialize_with = "crate::optional_bool")]
    pub nat_src_port: Option<bool>,
    /// `RouterOS` `out-interface` field.
    #[serde(rename = "out-interface", deserialize_with = "crate::optional_bool")]
    pub out_interface: Option<bool>,
    /// `RouterOS` `packets` field.
    #[serde(rename = "packets", deserialize_with = "crate::optional_bool")]
    pub packets: Option<bool>,
    /// `RouterOS` `protocol` field.
    #[serde(rename = "protocol", deserialize_with = "crate::optional_bool")]
    pub protocol: Option<bool>,
    /// `RouterOS` `src-address` field.
    #[serde(rename = "src-address", deserialize_with = "crate::optional_bool")]
    pub src_address: Option<bool>,
    /// `RouterOS` `src-address-mask` field.
    #[serde(rename = "src-address-mask", deserialize_with = "crate::optional_bool")]
    pub src_address_mask: Option<bool>,
    /// `RouterOS` `src-mac-address` field.
    #[serde(rename = "src-mac-address", deserialize_with = "crate::optional_bool")]
    pub src_mac_address: Option<bool>,
    /// `RouterOS` `src-port` field.
    #[serde(rename = "src-port", deserialize_with = "crate::optional_bool")]
    pub src_port: Option<bool>,
    /// `RouterOS` `sys-init-time` field.
    #[serde(rename = "sys-init-time", deserialize_with = "crate::optional_bool")]
    pub sys_init_time: Option<bool>,
    /// `RouterOS` `tcp-ack-num` field.
    #[serde(rename = "tcp-ack-num", deserialize_with = "crate::optional_bool")]
    pub tcp_ack_num: Option<bool>,
    /// `RouterOS` `tcp-flags` field.
    #[serde(rename = "tcp-flags", deserialize_with = "crate::optional_bool")]
    pub tcp_flags: Option<bool>,
    /// `RouterOS` `tcp-seq-num` field.
    #[serde(rename = "tcp-seq-num", deserialize_with = "crate::optional_bool")]
    pub tcp_seq_num: Option<bool>,
    /// `RouterOS` `tcp-window-size` field.
    #[serde(rename = "tcp-window-size", deserialize_with = "crate::optional_bool")]
    pub tcp_window_size: Option<bool>,
    /// `RouterOS` `tos` field.
    #[serde(rename = "tos", deserialize_with = "crate::optional_bool")]
    pub tos: Option<bool>,
    /// `RouterOS` `ttl` field.
    #[serde(rename = "ttl", deserialize_with = "crate::optional_bool")]
    pub ttl: Option<bool>,
    /// `RouterOS` `udp-length` field.
    #[serde(rename = "udp-length", deserialize_with = "crate::optional_bool")]
    pub udp_length: Option<bool>,
}

/// Response row from `/ip/traffic-flow/target/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficFlowTarget {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `NetFlow` collector address.
    pub dst_address: Option<IpAddr>,
    /// Source address for exported datagrams.
    pub src_address: Option<IpAddr>,
    /// `NetFlow` collector UDP port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// Export protocol version or IPFIX mode.
    pub version: Option<String>,
    /// Template refresh packet-count setting.
    pub v9_template_refresh: Option<String>,
    /// Template refresh timeout.
    pub v9_template_timeout: Option<String>,
    /// Whether this target is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}

/// Response row from `/ip/traffic-flow/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficFlow {
    /// Number of traffic-flow cache entries.
    pub cache_entries: Option<String>,
    /// Interfaces assigned to the VRF.
    pub interfaces: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Timeout for active traffic-flow records.
    pub active_flow_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Timeout for inactive traffic-flow records.
    pub inactive_flow_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Traffic-flow packet sampling interval.
    pub sampling_interval: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Traffic-flow packet sampling space.
    pub sampling_space: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether traffic-flow export is enabled.
    pub enabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether traffic-flow packet sampling is enabled.
    pub packet_sampling: Option<bool>,
}
