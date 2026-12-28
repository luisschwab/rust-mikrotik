// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/address/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpPrefix;

/// Response row from `/ip/address/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Address {
    /// Internal `RouterOS` row id.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Address with prefix length.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpPrefix>,
    /// Network address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub network: Option<IpAddr>,
    /// Configured interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Actual interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub actual_interface: Option<InterfaceName>,
    /// Whether the address is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the address is dynamic.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the address is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Address comment.
    pub comment: Option<String>,
    /// Whether the address belongs to a slave interface.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub slave: Option<bool>,
    /// Virtual routing and forwarding interface associated with the address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<InterfaceName>,
}
