// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/arp/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::ArpStatus;
use crate::primitives::ip::MacAddress;

/// Response row from `/ip/arp/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ArpEntry {
    /// Comment configured on the static ARP entry.
    pub comment: Option<String>,
    /// Internal `RouterOS` row id.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// IP address associated with the ARP entry.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// MAC address associated with the ARP entry.
    pub mac_address: Option<MacAddress>,
    /// Hostname associated with the ARP entry, when available.
    pub host_name: Option<String>,
    /// Interface where `RouterOS` sees this entry.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// ARP status.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<ArpStatus>,
    /// Whether the ARP entry is complete.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub complete: Option<bool>,
    /// Whether the ARP entry came from DHCP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dhcp: Option<bool>,
    /// Whether the ARP entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the ARP entry is dynamic.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the ARP entry is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether the ARP entry is published.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub published: Option<bool>,
    /// Whether a legacy `RouterOS` v6 ARP entry came from DHCP.
    #[serde(rename = "DHCP", deserialize_with = "crate::optional_bool")]
    pub dhcp_legacy: Option<bool>,
    /// Virtual routing and forwarding interface associated with the entry.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<InterfaceName>,
}
