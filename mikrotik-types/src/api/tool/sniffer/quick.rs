// SPDX-License-Identifier: MIT OR Apache-2.0

//! Snapshot rows streamed by `/tool/sniffer/quick`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::super::TcpFlag;
use crate::primitives::InterfaceName;
use crate::primitives::MacAddress;
use crate::primitives::SensitiveString;
use crate::primitives::SnifferDirection;
use crate::primitives::SnifferEndpointAddress;
use crate::primitives::SnifferTimestamp;

/// Protocol stack label in the quick view, which combines layer names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnifferQuickProtocol {
    /// IPv4 TCP traffic.
    #[serde(rename = "ip:tcp")]
    Ipv4Tcp,
    /// IPv4 UDP traffic.
    #[serde(rename = "ip:udp")]
    Ipv4Udp,
    /// IPv4 ICMP traffic.
    #[serde(rename = "ip:icmp")]
    Ipv4Icmp,
    /// IPv6 TCP traffic.
    #[serde(rename = "ipv6:tcp")]
    Ipv6Tcp,
    /// IPv6 UDP traffic.
    #[serde(rename = "ipv6:udp")]
    Ipv6Udp,
    /// Address Resolution Protocol traffic.
    #[serde(rename = "arp")]
    Arp,
    /// Preserve an additional protocol stack reported by another capture.
    #[serde(untagged)]
    Unknown(String),
}

/// A quick-view packet in a numbered snapshot section.
///
/// A later section can repeat earlier packet numbers. Stream row counts are
/// therefore not packet counts; callers must account for section snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SnifferQuickPacket {
    /// Snapshot section number, not a packet ID.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u64>,
    /// Packet sequence number within this capture.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub num: Option<u64>,
    /// Processor that captured the packet.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cpu: Option<u32>,
    /// Original frame size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub size: Option<u64>,
    /// Capturing interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Source link-layer address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub src_mac: Option<MacAddress>,
    /// Destination link-layer address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_mac: Option<MacAddress>,
    /// Source endpoint, including a service annotation when reported.
    pub src_address: Option<SnifferEndpointAddress>,
    /// Destination endpoint, including a service annotation when reported.
    pub dst_address: Option<SnifferEndpointAddress>,
    /// Time elapsed since capture started.
    pub time: Option<SnifferTimestamp>,
    /// Interface direction: quick-view arrows decode to receive/transmit.
    #[serde(rename = "dir")]
    pub direction: Option<SnifferDirection>,
    /// Combined link and transport protocol label.
    pub protocol: Option<SnifferQuickProtocol>,
    /// Whether the v6 packet passed through `FastPath`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub fp: Option<bool>,
    /// IPv4 packet size or IPv6 payload size, in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ip_packet_size: Option<u64>,
    /// IP TTL or hop limit.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ttl: Option<u8>,
    /// IPv4 Differentiated Services Code Point.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dscp: Option<u8>,
    /// Explicit Congestion Notification bits.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ecn: Option<u8>,
    /// IPv4 fragment offset.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fragment_offset: Option<u16>,
    /// IPv4 packet identification.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub identification: Option<u16>,
    /// IPv4 header size, in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ip_header_size: Option<u8>,
    /// TCP header flags in an expanded quick view.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_flags: Vec<TcpFlag>,
    /// Optional frame payload, excluded from public serialization and debug output.
    #[serde(skip_serializing)]
    pub data: Option<SensitiveString>,
}
