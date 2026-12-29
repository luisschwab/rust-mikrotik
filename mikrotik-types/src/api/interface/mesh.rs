// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/mesh/port/print`, `/interface/mesh/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ArpMode;
use crate::primitives::interface::ArpTimeout;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// An `/interface/mesh/port/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MeshPort {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Parent mesh interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mesh: Option<InterfaceName>,
    /// Member interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Path cost used by the mesh protocol.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub path_cost: Option<u32>,
    /// Mesh hello interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hello_interval: Option<RouterOsDuration>,
    /// Mesh port role in `RouterOS` wire syntax.
    pub port_type: Option<String>,
    /// Whether the row is dynamic.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the row is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether the port is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/mesh/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MeshInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Configured MAC address.
    pub admin_mac: Option<MacAddress>,
    /// Effective MAC address.
    pub mac_address: Option<MacAddress>,
    /// Whether the MAC address is generated automatically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub auto_mac: Option<bool>,
    /// ARP mode.
    pub arp: Option<ArpMode>,
    /// ARP timeout expression.
    pub arp_timeout: Option<ArpTimeout>,
    /// Configured MTU.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<u16>,
    /// HWMP default hop limit.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hwmp_default_hoplimit: Option<u32>,
    /// Lifetime of a path-reply message.
    pub hwmp_prep_lifetime: Option<String>,
    /// Whether a path request is destination-only.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hwmp_preq_destination_only: Option<bool>,
    /// Whether a path request can be forwarded and replied to.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hwmp_preq_reply_and_forward: Option<bool>,
    /// Maximum path-request retries.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hwmp_preq_retries: Option<u32>,
    /// Delay between path requests.
    pub hwmp_preq_waiting_time: Option<String>,
    /// Root announcement interval.
    pub hwmp_rann_interval: Option<String>,
    /// Root announcement lifetime.
    pub hwmp_rann_lifetime: Option<String>,
    /// Root announcement propagation delay.
    pub hwmp_rann_propagation_delay: Option<String>,
    /// Mesh portal mode.
    pub mesh_portal: Option<String>,
    /// Whether paths are reoptimized.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub reoptimize_paths: Option<bool>,
    /// Whether the interface is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the interface is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
