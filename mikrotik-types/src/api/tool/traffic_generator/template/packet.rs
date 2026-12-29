// SPDX-License-Identifier: MIT OR Apache-2.0

//! Raw and structured traffic generator packet templates.

use alloc::string::String;
use alloc::string::ToString as _;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::api::tool::TcpFlag;
use crate::api::tool::TrafficTemplateMacAddress;
use crate::api::tool::TrafficTemplatePort;
use crate::api::tool::TrafficTemplateRandomRange;
use crate::primitives::MacAddress;
use crate::primitives::ParseError;
use crate::primitives::ip::IpPrefix;

/// An IPv4/IPv6 address or prefix in a traffic-generator packet template.
///
/// `RouterOS` prints IPv4 host masks as bare addresses and retains IPv6 `/128` masks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct TrafficTemplateAddress(String);

impl TrafficTemplateAddress {
    /// Return the validated wire value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for TrafficTemplateAddress {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.parse::<IpAddr>().is_ok() || value.parse::<IpPrefix>().is_ok() {
            Ok(Self(value.to_string()))
        } else {
            Err(ParseError::IpEndpointAddress)
        }
    }
}

impl fmt::Display for TrafficTemplateAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for TrafficTemplateAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Payload generation mode for a traffic-generator template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrafficTemplateData {
    /// Fill the payload with incrementing bytes.
    Incrementing,
    /// Fill the payload with random bytes.
    Random,
    /// Fill the payload with a configured byte.
    SpecificByte,
    /// Leave the payload uninitialized.
    Uninitialized,
}

/// A `/tool/traffic-generator/raw-packet-template/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficRawPacketTemplate {
    /// Byte-offset and mask wire text, including an explicit empty unconfigured value.
    pub random_byte_offsets_and_masks: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Template name.
    pub name: Option<String>,
    /// Header bytes in `RouterOS` hexadecimal wire syntax.
    pub header: Option<String>,
    /// Header length in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub header_length: Option<u32>,
    /// IPv4 header offsets in bytes, including repeated encapsulation headers.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ip_header_offset: Vec<u32>,
    /// IPv6 header offsets in bytes.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ipv6_header_offset: Vec<u32>,
    /// TCP header offsets in bytes.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_header_offset: Vec<u32>,
    /// UDP header offsets in bytes when generated from a packet template.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub udp_header_offset: Vec<u32>,
    /// Whether the generated UDP checksum is computed dynamically.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_bool")]
    pub udp_compute_checksum: Option<bool>,
    /// Randomized header fields with their byte offsets, bit widths, and value ranges.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub random_ranges: Vec<TrafficTemplateRandomRange>,
    /// Traffic-generator port when this raw row was generated from a packet template.
    pub port: Option<String>,
    /// Payload generation mode.
    pub data: Option<TrafficTemplateData>,
    /// Hexadecimal payload byte when `data=specific-byte`.
    pub data_byte: Option<String>,
    /// Header offset for checksum calculation or `no-checksum`.
    pub compute_checksum_from_offset: Option<String>,
    /// Trailer mode in `RouterOS` wire syntax.
    pub special_footer: Option<String>,
    /// Whether this template was generated dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// A `/tool/traffic-generator/packet-template/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficPacketTemplate {
    /// Byte-offset and mask wire text, including an explicit empty unconfigured value.
    pub random_byte_offsets_and_masks: Option<String>,
    /// Generated header randomization ranges.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub random_ranges: Vec<TrafficTemplateRandomRange>,
    /// Assumed UDP source ports in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_udp_src_port: Vec<TrafficTemplatePort>,
    /// Assumed UDP destination ports in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_udp_dst_port: Vec<TrafficTemplatePort>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Template name.
    pub name: Option<String>,
    /// Header sequence in `RouterOS` wire syntax.
    pub header_stack: Option<String>,
    /// Source IPv4 addresses and prefixes.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ip_src: Vec<TrafficTemplateAddress>,
    /// Destination IPv4 addresses and prefixes.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ip_dst: Vec<TrafficTemplateAddress>,
    /// Explicit IPv4 differentiated-services values.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ip_dscp: Vec<u8>,
    /// Explicit IPv4 fragment offsets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ip_frag_off: Vec<u16>,
    /// Explicit IPv4 packet identifiers.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ip_id: Vec<u16>,
    /// Explicit IPv4 time-to-live values.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ip_ttl: Vec<u8>,
    /// Source IPv6 addresses and prefixes.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ipv6_src: Vec<TrafficTemplateAddress>,
    /// Destination IPv6 addresses and prefixes.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ipv6_dst: Vec<TrafficTemplateAddress>,
    /// IPv6 flow labels.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ipv6_flow_label: Vec<u32>,
    /// IPv6 hop limits.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ipv6_hop_limit: Vec<u8>,
    /// IPv6 traffic classes.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub ipv6_traffic_class: Vec<u8>,
    /// Explicit source MAC addresses and masks.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub mac_src: Vec<TrafficTemplateMacAddress>,
    /// Explicit UDP checksum values.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub udp_checksum: Vec<u16>,
    /// VLAN identifiers in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub vlan_id: Vec<u16>,
    /// VLAN priorities in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub vlan_priority: Vec<u8>,
    /// TCP source ports and inclusive ranges.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_src_port: Vec<TrafficTemplatePort>,
    /// TCP destination ports and inclusive ranges.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_dst_port: Vec<TrafficTemplatePort>,
    /// TCP sequence numbers.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_syn: Vec<u32>,
    /// TCP acknowledgment numbers.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_ack: Vec<u32>,
    /// TCP receive window sizes.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_window_size: Vec<u16>,
    /// TCP urgent pointers.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_urgent_pointer: Vec<u16>,
    /// TCP header lengths in 32-bit words.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_data_offset: Vec<u8>,
    /// Explicit IPv4 protocol identifiers.
    #[serde(deserialize_with = "crate::comma_list")]
    pub ip_protocol: Vec<String>,
    /// IPv6 next-header identifiers.
    #[serde(deserialize_with = "crate::comma_list")]
    pub ipv6_next_header: Vec<String>,
    /// Explicit Ethernet protocol identifiers.
    #[serde(deserialize_with = "crate::comma_list")]
    pub mac_protocol: Vec<String>,
    /// Encapsulated VLAN protocol identifiers.
    #[serde(deserialize_with = "crate::comma_list")]
    pub vlan_protocol: Vec<String>,
    /// TCP flags selected for the generated header.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub tcp_flags: Vec<TcpFlag>,
    /// Traffic-generator port.
    pub port: Option<String>,
    /// Payload generation mode.
    pub data: Option<TrafficTemplateData>,
    /// Hexadecimal payload byte when `data=specific-byte`.
    pub data_byte: Option<String>,
    /// Header offset for checksum calculation or `no-checksum`.
    pub compute_checksum_from_offset: Option<String>,
    /// Trailer mode in `RouterOS` wire syntax.
    pub special_footer: Option<String>,
    /// Assumed IPv4 differentiated-services value.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_ip_dscp: Vec<u8>,
    /// Assumed IPv4 fragment offset.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_ip_frag_off: Vec<u16>,
    /// Assumed IPv4 packet ID.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_ip_id: Vec<u16>,
    /// Assumed IPv4 protocol.
    #[serde(deserialize_with = "crate::comma_list")]
    pub assumed_ip_protocol: Vec<String>,
    /// Assumed IPv4 time to live.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_ip_ttl: Vec<u8>,
    /// Source addresses inferred when the explicit IPv4 source is unset.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_ip_src: Vec<TrafficTemplateAddress>,
    /// Destination addresses inferred when the explicit IPv4 destination is unset.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_ip_dst: Vec<TrafficTemplateAddress>,
    /// Explicit destination MAC addresses and masks in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub mac_dst: Vec<TrafficTemplateMacAddress>,
    /// Assumed destination MAC addresses in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_mac_dst: Vec<MacAddress>,
    /// Assumed source MAC addresses in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_mac_src: Vec<MacAddress>,
    /// Assumed Ethernet protocol identifiers in header order.
    #[serde(deserialize_with = "crate::comma_list")]
    pub assumed_mac_protocol: Vec<String>,
    /// Assumed UDP checksum values in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub assumed_udp_checksum: Vec<u16>,
    /// Explicit UDP source ports and inclusive ranges in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub udp_src_port: Vec<TrafficTemplatePort>,
    /// Explicit UDP destination ports and inclusive ranges in header order.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub udp_dst_port: Vec<TrafficTemplatePort>,
    /// Administrator comment.
    pub comment: Option<String>,
}
