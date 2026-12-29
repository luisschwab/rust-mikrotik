// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ipv6/neighbor/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;

/// Response row from `/ipv6/neighbor/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6Neighbor {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// IPv6 address of the neighbor entry.
    pub address: Option<IpAddr>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    /// MAC address associated with this row.
    pub mac_address: Option<MacAddress>,
    /// Current neighbor discovery status.
    pub status: Option<String>,
    /// Whether this neighbor entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether this neighbor entry was created dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the neighbor advertises itself as a router.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub router: Option<bool>,
    /// Virtual routing and forwarding interface associated with the neighbor.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<InterfaceName>,
}
