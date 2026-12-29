// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/ospf/nbma-neighbor/print`, `/routing/ospf/static-neighbor/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::ScopedIpAddress;
use crate::primitives::system::RouterOsDuration;

/// A `RouterOS` 6 `/routing/ospf/nbma-neighbor/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfNbmaNeighborV6 {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Neighbor IP address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// Parent OSPF instance.
    pub instance: Option<String>,
    /// Interval between NBMA polls.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub poll_interval: Option<RouterOsDuration>,
    /// Neighbor priority.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub priority: Option<u32>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// A `/routing/ospf/static-neighbor/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfStaticNeighbor {
    /// Diagnostic explaining why this configuration is inactive.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Neighbor address and egress interface scope.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<ScopedIpAddress>,
    /// OSPF area name.
    pub area: Option<String>,
    /// OSPF instance ID.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub instance_id: Option<u8>,
    /// Poll interval while the neighbor is down.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub poll_interval: Option<RouterOsDuration>,
    /// Whether this neighbor is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether this neighbor is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
