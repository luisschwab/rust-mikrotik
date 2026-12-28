// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/macvlan/print`.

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

/// Response row from `/interface/macvlan/print` on supported `RouterOS` releases.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MacvlanInterface {
    /// Whether ARP acceptance is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub arp_accept: Option<bool>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Parent interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Interface MAC address.
    pub mac_address: Option<MacAddress>,
    /// MACVLAN operating mode.
    pub mode: Option<String>,
    /// ARP policy.
    pub arp: Option<ArpMode>,
    /// ARP timeout mode or duration.
    pub arp_timeout: Option<ArpTimeout>,
    /// Configured interface MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<Mtu>,
    /// Loop protection mode.
    pub loop_protect: Option<LoopProtection>,
    /// Loop protection recovery delay.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub loop_protect_disable_time: Option<RouterOsDuration>,
    /// Loop protection probe interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub loop_protect_send_interval: Option<RouterOsDuration>,
    /// Loop protection state.
    pub loop_protect_status: Option<LoopProtectionStatus>,
    /// Whether the interface is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the interface is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
