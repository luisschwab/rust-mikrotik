// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static and dynamic server interfaces for PPP protocols carried over IP.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::RouterOsDuration;
use crate::primitives::interface::InterfaceName;

/// Common server row for L2TP, PPTP, SSTP, and `OpenVPN` interfaces.
///
/// Each endpoint retains its own snapshot section and failures. These protocols
/// identify their transport peer by IP address; `PPPoE` uses a different row
/// model because its identically named `remote-address` field is a MAC address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PppIpServerInterface {
    /// Whether encryption is hardware accelerated.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw_crypto: Option<bool>,
    /// Address reported by the connected client.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub client_address: Option<IpAddr>,
    /// Internal static or dynamically allocated row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured or generated interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Account associated with this interface.
    pub user: Option<String>,
    /// IP transport endpoint of the connected peer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_address: Option<IpAddr>,
    /// Negotiated transmit MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<u16>,
    /// Negotiated receive MRU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mru: Option<u16>,
    /// Whether the connection is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the interface was created by an incoming connection.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether a static binding is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Duration of the current connection.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// Negotiated compression or encryption expression.
    pub encoding: Option<String>,
    /// Comment on a static binding.
    pub comment: Option<String>,
}

/// Finite monitor response for a configured, inactive PPP server binding.
///
/// CHR returns the binding's user without connected-session properties. Active
/// session shapes require their own captured evidence before expanding this model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PppServerMonitor {
    /// Service advertised by an inactive `PPPoE` server binding, including an empty v6 service.
    pub service: Option<String>,
    /// Account bound to the selected static server interface.
    pub user: Option<String>,
}
