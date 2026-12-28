// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/caps-man/interface/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::InterfaceName;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::ip::MacAddress;

/// Response row from `/caps-man/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Controller interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether this interface is administratively disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make the configuration inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether the radio interface is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether a CAP radio is bound to the interface.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bound: Option<bool>,
    /// Whether this is a master radio interface.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub master: Option<bool>,
    /// Master interface reference, including the native `none` sentinel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub master_interface: Option<InterfaceName>,
    /// Interface MAC address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_address: Option<MacAddress>,
    /// Radio identity used for controller matching.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub radio_mac: Option<MacAddress>,
    /// ARP cache lifetime, including automatic selection.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub arp_timeout: Option<ArpTimeout>,
    /// Explicit SSID override.
    #[serde(rename = "configuration.ssid")]
    pub configuration_ssid: Option<String>,
    /// Explicit frequencies in MHz.
    #[serde(rename = "channel.frequency", deserialize_with = "crate::comma_list_from_str")]
    pub channel_frequency: Vec<u32>,
}
