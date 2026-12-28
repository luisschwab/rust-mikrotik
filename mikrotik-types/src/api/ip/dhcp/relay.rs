// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dhcp-relay/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/ip/dhcp-relay/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpRelay {
    /// Explicit remote identifier inserted into DHCP relay-agent information.
    pub relay_info_remote_id: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Relay name.
    pub name: Option<String>,
    /// Interface receiving client requests.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Relay source address.
    pub local_address: Option<IpAddr>,
    /// Destination DHCP server or server list.
    pub dhcp_server: Option<String>,
    /// DHCP server VRF on supported releases.
    pub dhcp_server_vrf: Option<String>,
    /// Delay threshold syntax reported by `RouterOS`.
    pub delay_threshold: Option<String>,
    /// Whether relay-agent information is added.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_relay_info: Option<bool>,
    /// Whether the local address is used as the source IP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub local_address_as_src_ip: Option<bool>,
    /// Whether the relay is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the configuration is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
}
