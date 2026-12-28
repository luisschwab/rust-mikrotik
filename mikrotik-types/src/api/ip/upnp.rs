// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/upnp/interfaces/print`, `/ip/upnp/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/ip/upnp/interfaces/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct UpnpInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface assigned the `UPnP` role.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Internal or external `UPnP` role.
    #[serde(rename = "type")]
    pub interface_type: Option<String>,
    /// Forced external address.
    pub forced_ip: Option<IpAddr>,
    /// Whether `RouterOS` generated the row.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}

/// Response row from `/ip/upnp/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Upnp {
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `UPnP` may disable the external interface.
    pub allow_disable_external_interface: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `UPnP` displays its dummy firewall rule.
    pub show_dummy_rule: Option<bool>,
}
