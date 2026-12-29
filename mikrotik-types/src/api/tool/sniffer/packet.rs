// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/tool/sniffer` menu family.

use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::api::tool::TcpFlag;
use crate::primitives::InterfaceName;
use crate::primitives::MacAddress;
use crate::primitives::SensitiveString;
use crate::primitives::SnifferCounterPair;
use crate::primitives::SnifferDirection;
use crate::primitives::SnifferEndpointAddress;
use crate::primitives::SnifferIpProtocol;
use crate::primitives::SnifferMacProtocol;
use crate::primitives::SnifferProtocolPort;
use crate::primitives::SnifferTimestamp;
use crate::primitives::SnifferTrafficShare;

/// Response row from `/tool/sniffer/packet/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SnifferPacket {
    /// Internal capture row ID.
    #[serde(rename = ".id")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Capture packet sequence number.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub num: Option<u64>,
    /// Processor that captured the frame.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cpu: Option<u32>,
    /// Reported frame size in bytes; stored frame data can be truncated.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub size: Option<u64>,
    /// Reported IP size: IPv4 total length or IPv6 payload length, in bytes.
    #[serde(rename = "ip-packet-size")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ip_packet_size: Option<u64>,
    /// IPv4 TTL or IPv6 hop limit.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ttl: Option<u8>,
    /// Interface on which the frame was captured.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Source link-layer address.
    #[serde(rename = "src-mac")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub src_mac: Option<MacAddress>,
    /// Destination link-layer address.
    #[serde(rename = "dst-mac")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_mac: Option<MacAddress>,
    /// Source network address and transport port when applicable.
    #[serde(rename = "src-address")]
    pub src_address: Option<SnifferEndpointAddress>,
    /// Destination network address and transport port when applicable.
    #[serde(rename = "dst-address")]
    pub dst_address: Option<SnifferEndpointAddress>,
    /// Elapsed time since capture began.
    pub time: Option<SnifferTimestamp>,
    /// Frame direction relative to this interface.
    pub direction: Option<SnifferDirection>,
    /// Link-layer payload protocol.
    pub protocol: Option<SnifferMacProtocol>,
    /// Network or transport protocol.
    #[serde(rename = "ip-protocol")]
    pub ip_protocol: Option<SnifferIpProtocol>,
    /// IPv4 Differentiated Services Code Point.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dscp: Option<u8>,
    /// IPv4 Explicit Congestion Notification bits on v7.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ecn: Option<u8>,
    /// Whether the frame passed through `FastPath` on v6.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub fp: Option<bool>,
    /// IPv4 fragment offset.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fragment_offset: Option<u16>,
    /// IPv4 packet identification.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub identification: Option<u16>,
    /// IPv4 header size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ip_header_size: Option<u8>,
    /// TCP header flags reported by the capture.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_flags: Vec<TcpFlag>,
    /// Frame payload, which can contain credentials or authentication keys.
    #[serde(skip_serializing)]
    pub data: Option<SensitiveString>,
}

/// Response row from `/tool/sniffer/protocol/print`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SnifferProtocol {
    /// Internal aggregate row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Captured frame bytes attributed to this protocol.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
    /// Captured packet count attributed to this protocol.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Link-layer payload protocol.
    pub protocol: Option<SnifferMacProtocol>,
    /// Network or transport protocol for a nested aggregate.
    pub ip_protocol: Option<SnifferIpProtocol>,
    /// Transport port for a nested aggregate, including its service annotation.
    pub port: Option<SnifferProtocolPort>,
    /// Share of captured traffic.
    pub share: Option<SnifferTrafficShare>,
}

/// Response row from `/tool/sniffer/host/print` (populated by IPv4 traffic).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SnifferHost {
    /// Internal host counter row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Host whose traffic is counted.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// Current directional rates in bits per second.
    pub rate: Option<SnifferCounterPair>,
    /// Peak directional rates in bits per second.
    pub peak_rate: Option<SnifferCounterPair>,
    /// Total directional frame bytes.
    pub total: Option<SnifferCounterPair>,
}

/// Response row from `/tool/sniffer/connection/print` (populated by IPv4 TCP).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SnifferConnection {
    /// Internal tracked connection row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Whether the captured TCP connection is still active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active: Option<bool>,
    /// Source endpoint, preserving any service annotation.
    pub src_address: Option<SnifferEndpointAddress>,
    /// Destination endpoint, preserving any service annotation.
    pub dst_address: Option<SnifferEndpointAddress>,
    /// Directional TCP payload byte counts.
    pub bytes: Option<SnifferCounterPair>,
    /// Directional maximum segment sizes.
    pub mss: Option<SnifferCounterPair>,
    /// Directional TCP retransmission counts.
    pub resends: Option<SnifferCounterPair>,
}
