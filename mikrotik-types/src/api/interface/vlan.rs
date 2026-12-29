// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/vlan/print`.

use alloc::string::String;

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

/// Response row from `/interface/vlan/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct VlanInterface {
    /// Whether ARP acceptance is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub arp_accept: Option<bool>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this vlan interface.
    pub name: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    /// Comment configured on this vlan interface.
    pub comment: Option<String>,
    /// ARP handling mode.
    pub arp: Option<ArpMode>,
    /// Timeout used for learned ARP entries.
    pub arp_timeout: Option<ArpTimeout>,
    /// Loop protection mode.
    pub loop_protect: Option<LoopProtection>,
    /// Duration an interface stays disabled after loop detection.
    pub loop_protect_disable_time: Option<RouterOsDuration>,
    /// Interval between loop-protection probe packets.
    pub loop_protect_send_interval: Option<RouterOsDuration>,
    /// Current loop-protection status.
    pub loop_protect_status: Option<LoopProtectionStatus>,
    /// MAC address associated with this row.
    pub mac_address: Option<MacAddress>,
    /// Configured MTU.
    pub mtu: Option<Mtu>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Layer-2 MTU.
    pub l2mtu: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// VLAN ID.
    pub vlan_id: Option<u16>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    pub running: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether MVRP is enabled.
    pub mvrp: Option<bool>,
    /// Whether this VLAN is currently offloaded to hardware.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw_offloaded: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the VLAN interface uses the 802.1ad service tag.
    pub use_service_tag: Option<bool>,
}
