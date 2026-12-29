// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/ospf/interface/print`, `/routing/ospf/interface-template/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// An `/routing/ospf/interface/print` row across `RouterOS` 6 and 7.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfInterfaceV6 {
    /// Backup designated router.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub backup_designated_router: Option<core::net::Ipv4Addr>,
    /// Designated router.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub designated_router: Option<core::net::Ipv4Addr>,
    /// Active OSPF network type.
    pub used_network_type: Option<String>,
    /// Fully adjacent neighbors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub adjacent_neighbors: Option<u32>,
    /// Owning OSPF instance.
    pub instance: Option<String>,
    /// Local interface address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ip_address: Option<core::net::IpAddr>,
    /// Discovered neighbors.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub neighbors: Option<u32>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Attached interface name.
    pub interface: Option<String>,
    /// Interface address in `RouterOS` wire syntax on v7.
    pub address: Option<String>,
    /// OSPF area on v7.
    pub area: Option<String>,
    /// Authentication method.
    pub authentication: Option<String>,
    /// Authentication secret, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub authentication_key: Option<SensitiveString>,
    /// Authentication key identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub authentication_key_id: Option<u32>,
    /// OSPF interface cost.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cost: Option<u32>,
    /// Dead-peer detection interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dead_interval: Option<RouterOsDuration>,
    /// Hello packet interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hello_interval: Option<RouterOsDuration>,
    /// OSPF instance identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub instance_id: Option<u32>,
    /// OSPF network mode.
    pub network_type: Option<String>,
    /// Router election priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<u32>,
    /// Retransmission interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub retransmit_interval: Option<RouterOsDuration>,
    /// Link transmission delay.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub transmit_delay: Option<RouterOsDuration>,
    /// Whether this interface only listens for OSPF packets.
    #[serde(deserialize_with = "crate::optional_presence_bool")]
    pub passive: Option<bool>,
    /// Whether BFD monitors the neighbor.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_bfd: Option<bool>,
    /// Whether this is a dynamically generated interface row.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Current OSPF interface state on v7.
    pub state: Option<String>,
    /// OSPF interface type on newer v7 releases.
    #[serde(rename = "type")]
    pub interface_type: Option<String>,
    /// Whether the interface is currently inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// A `/routing/ospf/interface-template/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfInterfaceTemplate {
    /// Diagnostic explaining why this configuration is inactive.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row ID in `RouterOS` template order, when reported.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// OSPF area name.
    pub area: Option<String>,
    /// Interface selector in `RouterOS` wire syntax.
    pub interfaces: Option<String>,
    /// Network selectors in `RouterOS` wire syntax.
    pub networks: Option<String>,
    /// OSPF authentication mode.
    pub auth: Option<String>,
    /// OSPF authentication key identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub auth_id: Option<u32>,
    /// OSPF authentication key, excluded from snapshots.
    #[serde(skip_serializing)]
    pub auth_key: Option<SensitiveString>,
    /// Interface cost.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cost: Option<u32>,
    /// Dead-peer detection interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dead_interval: Option<RouterOsDuration>,
    /// Hello packet interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hello_interval: Option<RouterOsDuration>,
    /// OSPF instance identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub instance_id: Option<u32>,
    /// Router election priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<u32>,
    /// Retransmission interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub retransmit_interval: Option<RouterOsDuration>,
    /// Link transmission delay.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub transmit_delay: Option<RouterOsDuration>,
    /// OSPF interface type.
    #[serde(rename = "type")]
    pub interface_type: Option<String>,
    /// Whether the interface is passive.
    #[serde(deserialize_with = "crate::optional_presence_bool")]
    pub passive: Option<bool>,
    /// Whether BFD monitors the neighbor.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_bfd: Option<bool>,
    /// Whether the template is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether the template is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
