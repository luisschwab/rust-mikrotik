// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wifi/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;

/// Response row from `/interface/wifi/print`, including unbound controller interfaces.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Owned or provisioned interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// MAC identity of the referenced radio, which may be unbound.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub radio_mac: Option<MacAddress>,
    /// Interface MAC address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_address: Option<MacAddress>,
    /// Layer-2 MTU exposed after an unbound interface is enabled.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub l2mtu: Option<u32>,
    /// ARP cache lifetime or automatic selection.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub arp_timeout: Option<ArpTimeout>,
    /// Locally configured SSID.
    #[serde(rename = "configuration.ssid")]
    pub configuration_ssid: Option<String>,
    /// Named configuration profile.
    pub configuration: Option<String>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether a radio is currently bound.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bound: Option<bool>,
    /// Whether this is a master rather than a virtual interface.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub master: Option<bool>,
    /// Whether dependencies make the interface inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether the interface is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the interface is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
