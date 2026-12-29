// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wireless/cap/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::interface::InterfaceName;

/// Response row from `/interface/wireless/cap/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WirelessCap {
    /// Explicit manager addresses.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub caps_man_addresses: Vec<IpAddr>,
    /// Permitted manager certificate common names.
    #[serde(deserialize_with = "crate::comma_list")]
    pub caps_man_certificate_common_names: Vec<String>,
    /// Permitted manager identities.
    #[serde(deserialize_with = "crate::comma_list")]
    pub caps_man_names: Vec<String>,
    /// Interfaces used to discover managers.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub discovery_interfaces: Vec<InterfaceName>,
    /// Wireless interfaces managed by CAP.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub interfaces: Vec<InterfaceName>,
    /// Bridge used by CAP interfaces, or `none`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Certificate selected for CAP authentication, or `none`.
    pub certificate: Option<String>,
    /// Whether CAP mode is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// Whether the CAP stays locked to its manager.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub lock_to_caps_man: Option<bool>,
    /// Whether virtual wireless interfaces are static.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub static_virtual: Option<bool>,
}
