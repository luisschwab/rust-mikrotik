// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bgp/instance/vrf/print`, `/routing/bgp/instance/print`.

use alloc::string::String;
use core::net::IpAddr;
use core::net::Ipv4Addr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::routing::RoutingTableName;

/// A `RouterOS` 6 `/routing/bgp/instance/vrf/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingBgpInstanceVrfV6 {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Parent BGP instance.
    pub instance: Option<String>,
    /// Policy routing mark exported through this BGP instance.
    pub routing_mark: Option<String>,
    /// Incoming route filter chain.
    pub in_filter: Option<String>,
    /// Outgoing route filter chain.
    pub out_filter: Option<String>,
    /// Whether connected routes are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_connected: Option<bool>,
    /// Whether OSPF routes are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_ospf: Option<bool>,
    /// Whether routes from other BGP instances are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_other_bgp: Option<bool>,
    /// Whether RIP routes are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_rip: Option<bool>,
    /// Whether static routes are redistributed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_static: Option<bool>,
    /// Whether a missing dependency makes this row invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// Response row from `/routing/bgp/instance/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpInstance {
    /// Explicit route-reflector cluster identifier on legacy instances.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cluster_id: Option<Ipv4Addr>,
    /// Output routing filter chain used by the v6 instance.
    pub out_filter: Option<String>,
    /// Routing table used by the v6 instance.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub routing_table: Option<RoutingTableName>,
    /// .id reported by `RouterOS`.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Name reported by `RouterOS`.
    pub name: Option<String>,
    /// As reported by `RouterOS`.
    #[serde(rename = "as", deserialize_with = "crate::optional_from_str")]
    pub asn: Option<u32>,
    /// Router id reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub router_id: Option<IpAddr>,
    /// Client to client reflection reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub client_to_client_reflection: Option<bool>,
    /// Default reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Ignore as path len reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ignore_as_path_len: Option<bool>,
    /// Inactive reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Redistribute connected reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_connected: Option<bool>,
    /// Redistribute ospf reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_ospf: Option<bool>,
    /// Redistribute other bgp reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_other_bgp: Option<bool>,
    /// Redistribute rip reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_rip: Option<bool>,
    /// Redistribute static reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub redistribute_static: Option<bool>,
    /// Comment reported by `RouterOS`.
    pub comment: Option<String>,
}
