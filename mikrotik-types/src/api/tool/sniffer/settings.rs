// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/sniffer/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::SnifferBufferSize;
use crate::primitives::ip::IpPrefix;

/// Response row from `/tool/sniffer/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Sniffer {
    /// Capture output filename, including an empty value when disabled.
    pub file_name: Option<String>,
    /// CPU core selected by the filter; empty means all cores.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub filter_cpu: Option<u32>,
    /// IP address and prefix selectors for captured packets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub filter_dst_ip_address: Vec<IpPrefix>,
    /// IP address and prefix selectors for captured packets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub filter_dst_ipv6_address: Vec<IpPrefix>,
    /// IP address and prefix selectors for captured packets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub filter_ipv6_address: Vec<IpPrefix>,
    /// IP address and prefix selectors for captured packets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub filter_src_ip_address: Vec<IpPrefix>,
    /// IP address and prefix selectors for captured packets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub filter_src_ipv6_address: Vec<IpPrefix>,
    /// Comma-separated packet selectors, preserving mask and range syntax.
    #[serde(deserialize_with = "crate::comma_list")]
    pub filter_dst_mac_address: Vec<String>,
    /// Comma-separated packet selectors, preserving mask and range syntax.
    #[serde(deserialize_with = "crate::comma_list")]
    pub filter_mac_address: Vec<String>,
    /// Comma-separated packet selectors, preserving mask and range syntax.
    #[serde(deserialize_with = "crate::comma_list")]
    pub filter_src_mac_address: Vec<String>,
    /// Comma-separated packet selectors, preserving mask and range syntax.
    #[serde(deserialize_with = "crate::comma_list")]
    pub filter_dst_port: Vec<String>,
    /// Comma-separated packet selectors, preserving mask and range syntax.
    #[serde(deserialize_with = "crate::comma_list")]
    pub filter_src_port: Vec<String>,
    /// Packet size or size-range selector in bytes.
    pub filter_size: Option<String>,
    /// VLAN IDs selected by the capture filter.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub filter_vlan: Vec<u16>,

    /// Filter ip address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub filter_ip_address: Vec<IpPrefix>,
    /// Filter port reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list")]
    pub filter_port: Vec<String>,

    /// Packet direction matched by the sniffer filter.
    pub filter_direction: Option<String>,
    /// Boolean operator used between sniffer filter entries.
    pub filter_operator_between_entries: Option<String>,
    /// Packet stream selected by the sniffer filter.
    pub filter_stream: Option<String>,
    /// Whether sniffer quick view includes frame data.
    pub quick_show_frame: Option<String>,
    /// Remote server that receives streamed sniffer packets.
    pub streaming_server: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum capture file size; the API reports an implicit KiB count.
    pub file_limit: Option<SnifferBufferSize>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Memory limit; the API reports an implicit KiB count.
    pub memory_limit: Option<SnifferBufferSize>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the sniffer memory buffer wraps when full.
    pub memory_scroll: Option<bool>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of rows shown by sniffer quick view.
    pub quick_rows: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the sniffer captures packet headers only.
    pub only_headers: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    pub running: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether packet streaming is enabled for the sniffer.
    pub streaming_enabled: Option<bool>,
    /// Interfaces selected by the sniffer filter.
    pub filter_interface: Option<String>,
    /// IP protocols selected by the sniffer filter.
    pub filter_ip_protocol: Option<String>,
    /// MAC protocols selected by the sniffer filter.
    pub filter_mac_protocol: Option<String>,
    /// Maximum captured bytes per packet.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_packet_size: Option<u32>,
}
