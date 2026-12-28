// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/ethernet/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ArpMode;
use crate::primitives::LoopProtection;
use crate::primitives::LoopProtectionStatus;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/ethernet/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", from = "super::wire::EthernetInterfaceRow")]
pub struct EthernetInterface {
    /// Whether ARP acceptance is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub arp_accept: Option<bool>,
    /// Printed Ethernet cable-pair setting.
    pub cable_settings: Option<String>,
    /// Whether Ethernet full duplex is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub full_duplex: Option<bool>,
    /// Whether carrier detection is ignored for running state.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disable_running_check: Option<bool>,
    /// Configured Ethernet link speed in `RouterOS` wire syntax.
    pub speed: Option<String>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this ethernet interface.
    pub name: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Factory default interface name.
    pub default_name: Option<InterfaceName>,
    /// Comment configured on this ethernet interface.
    pub comment: Option<String>,
    /// Advertised addresses or link capabilities.
    pub advertise: Option<String>,
    /// ARP handling mode.
    pub arp: Option<ArpMode>,
    /// Timeout used for learned ARP entries.
    pub arp_timeout: Option<ArpTimeout>,
    /// Configured interface bandwidth setting.
    pub bandwidth: Option<String>,
    /// Loop protection mode.
    pub loop_protect: Option<LoopProtection>,
    /// Current loop-protection status.
    pub loop_protect_status: Option<LoopProtectionStatus>,
    /// Receive flow-control mode.
    pub rx_flow_control: Option<String>,
    /// Transmit flow-control mode.
    pub tx_flow_control: Option<String>,
    /// Switch chip or switch group associated with the interface.
    pub switch: Option<String>,
    /// MAC address associated with this row.
    pub mac_address: Option<MacAddress>,
    /// Original hardware MAC address.
    pub orig_mac_address: Option<MacAddress>,
    /// Configured MTU.
    pub mtu: Option<Mtu>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Layer-2 MTU.
    pub l2mtu: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Duration an interface stays disabled after loop detection.
    pub loop_protect_disable_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interval between loop-protection probe packets.
    pub loop_protect_send_interval: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether Ethernet link autonegotiation is enabled.
    pub auto_negotiation: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    pub running: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the Ethernet interface is a slave interface.
    pub slave: Option<bool>,
    #[serde(flatten)]
    /// Driver and hardware counters reported by this row.
    pub counters: EthernetCounters,
}

/// Ethernet packet and byte counters shared by Ethernet menus.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct EthernetCounters {
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Bytes received by the Ethernet driver.
    pub driver_rx_byte: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received packet count.
    pub driver_rx_packet: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Bytes transmitted by the Ethernet driver.
    pub driver_tx_byte: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted packet count.
    pub driver_tx_packet: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received byte count.
    pub rx_bytes: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted byte count.
    pub tx_bytes: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received broadcast Ethernet frames.
    pub rx_broadcast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted broadcast Ethernet frames.
    pub tx_broadcast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received multicast Ethernet frames.
    pub rx_multicast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmitted multicast Ethernet frames.
    pub tx_multicast: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received Ethernet frames with FCS errors.
    pub rx_fcs_error: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Received Ethernet frames with alignment errors.
    pub rx_align_error: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Receive overflow counter.
    pub rx_overflow: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmit collision counter.
    pub tx_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Excessive transmit collision counter.
    pub tx_excessive_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Late transmit collision counter.
    pub tx_late_collision: Vec<u64>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Transmit underrun counter.
    pub tx_underrun: Vec<u64>,
}
