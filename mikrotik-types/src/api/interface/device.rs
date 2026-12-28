// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::InterfaceType;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::InterfaceMacAddress;
use crate::primitives::system::RouterOsDateTime;

/// Response row from `/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Interface {
    /// Advisory text supplied for interfaces with special support limitations.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Internal `RouterOS` row id, when returned.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Default interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub default_name: Option<InterfaceName>,
    /// Interface type, for example `ether`, `bridge`, `vlan`, or `wg`.
    #[serde(rename = "type")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface_type: Option<InterfaceType>,
    /// Interface MAC address.
    pub mac_address: Option<InterfaceMacAddress>,
    /// Configured MTU. `RouterOS` may return numeric values or `auto`.
    pub mtu: Option<Mtu>,
    /// Actual MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub actual_mtu: Option<u32>,
    /// Layer-2 MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub l2mtu: Option<u32>,
    /// Maximum layer-2 MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_l2mtu: Option<u32>,
    /// Whether the interface is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the interface currently has no active link or peer.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether the interface is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Interface comment.
    pub comment: Option<String>,
    /// Number of link-down events.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub link_downs: Option<u64>,
    /// Last link-up timestamp as local `RouterOS` date/time.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_link_up_time: Option<RouterOsDateTime>,
    /// Last link-down timestamp as local `RouterOS` date/time.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_link_down_time: Option<RouterOsDateTime>,
    /// Whether this interface is a slave of another interface.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub slave: Option<bool>,
    /// Received bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_byte: Option<u64>,
    /// Received packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_packet: Option<u64>,
    /// Receive drops.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_drop: Option<u64>,
    /// Receive errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_error: Option<u64>,
    /// Transmitted bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_byte: Option<u64>,
    /// Transmitted packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_packet: Option<u64>,
    /// Transmit drops.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_drop: Option<u64>,
    /// Transmit errors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_error: Option<u64>,
    /// Transmit queue drops.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_queue_drop: Option<u64>,
    /// Fast-path received bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fp_rx_byte: Option<u64>,
    /// Fast-path received packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fp_rx_packet: Option<u64>,
    /// Fast-path transmitted bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fp_tx_byte: Option<u64>,
    /// Fast-path transmitted packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fp_tx_packet: Option<u64>,
    /// Fast-path receive-packet-steering drops.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub fp_rps_drop: Option<u64>,
    /// Whether this interface was created dynamically by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Virtual routing and forwarding interface associated with this interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<InterfaceName>,
}
