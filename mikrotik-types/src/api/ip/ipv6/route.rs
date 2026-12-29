// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ipv6/route/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::GatewayCheck;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpPrefix;
use crate::primitives::routing::RouteGateway;
use crate::primitives::routing::RoutingTableName;

/// Response row from `/ipv6/route/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6Route {
    /// Whether this route discards packets; the configuration API uses an empty presence flag.
    #[serde(deserialize_with = "crate::optional_presence_bool")]
    pub blackhole: Option<bool>,
    /// Whether this route was installed by DHCP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dhcp: Option<bool>,
    /// VRF interface associated with this route.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf_interface: Option<InterfaceName>,

    /// Gateway status reported by `RouterOS`.
    pub gateway_status: Option<String>,
    /// Ospf reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ospf: Option<bool>,
    /// Ospf metric reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ospf_metric: Option<u64>,
    /// Ospf type reported by `RouterOS`.
    pub ospf_type: Option<String>,
    /// Check gateway reported by `RouterOS`.
    pub check_gateway: Option<GatewayCheck>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Destination address or destination address matcher.
    pub dst_address: Option<IpPrefix>,
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    /// Configured gateway value.
    pub gateway: Option<RouteGateway>,
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    /// Resolved immediate gateway value; blackhole routes report an empty value.
    pub immediate_gw: Option<RouteGateway>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Routing table name.
    pub routing_table: Option<RoutingTableName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Administrative distance used during route selection.
    pub distance: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Route scope value.
    pub scope: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Target scope used to resolve the route gateway.
    pub target_scope: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is active.
    pub active: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is inactive.
    pub inactive: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(rename = "static", deserialize_with = "crate::optional_bool")]
    /// Whether this is a static route.
    pub static_route: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is a connected route.
    pub connect: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether equal-cost multipath is active for this route.
    pub ecmp: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the route is hardware offloaded.
    pub hw_offloaded: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether hardware offload is suppressed.
    pub suppress_hw_offload: Option<bool>,
    /// Route comment.
    pub comment: Option<String>,
}
