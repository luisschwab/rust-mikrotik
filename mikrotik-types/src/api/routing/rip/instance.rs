// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/rip/print`, `/routing/rip/instance/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::routing::RoutingTableName;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/routing/rip/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingRip {
    /// Default-route distribution mode.
    pub distribute_default: Option<String>,
    /// Time before obsolete routes are discarded.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub garbage_timer: Option<RouterOsDuration>,
    /// Metric applied to BGP routes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub metric_bgp: Option<u16>,
    /// Metric applied to connected routes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub metric_connected: Option<u16>,
    /// Metric applied to a default route.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub metric_default: Option<u16>,
    /// Metric applied to OSPF routes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub metric_ospf: Option<u16>,
    /// Metric applied to static routes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub metric_static: Option<u16>,
    /// Whether BGP routes are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_bgp: Option<bool>,
    /// Whether connected routes are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_connected: Option<bool>,
    /// Whether OSPF routes are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_ospf: Option<bool>,
    /// Whether static routes are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_static: Option<bool>,
    /// Routing table associated with RIP.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub routing_table: Option<RoutingTableName>,
    /// Route timeout interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub timeout_timer: Option<RouterOsDuration>,
    /// Interval between RIP updates.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub update_timer: Option<RouterOsDuration>,
}

/// Policy controlling default-route origination by a RIP instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RipDefaultOrigination {
    /// Do not originate a default route.
    Never,
    /// Originate a default route independently of the routing table.
    Always,
    /// Originate a default route only while one is installed.
    IfInstalled,
}

/// A `/routing/rip/instance/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingRipInstance {
    /// Policy governing default-route advertisements.
    pub originate_default: Option<RipDefaultOrigination>,
    /// Time before a route is considered unreachable, reported in seconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub route_timeout: Option<RouterOsDuration>,
    /// Delay before an unreachable route is removed, reported in seconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub route_gc_timeout: Option<RouterOsDuration>,
    /// Period between routing updates, reported in seconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub update_interval: Option<RouterOsDuration>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Instance name.
    pub name: Option<String>,
    /// `RouterOS` address-family selector.
    pub afi: Option<String>,
    /// Whether this instance is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
