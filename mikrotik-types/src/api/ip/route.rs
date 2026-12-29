// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/ip/route` menu family.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::BgpOrigin;
use crate::primitives::BgpRouteDistinguisher;
use crate::primitives::GatewayCheck;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpPrefix;
use crate::primitives::ip::ScopedIpAddress;
use crate::primitives::routing::RouteGateway;
use crate::primitives::routing::RouteType;
use crate::primitives::routing::RoutingTableName;

/// Response row from `/ip/route/cache/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpRouteCache {
    /// Current route cache entry count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cache_size: Option<u64>,
    /// Configured maximum route cache entry count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_cache_size: Option<u64>,
}

/// Response row from `/ip/route/nexthop/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpRouteNexthop {
    /// Resolved forwarding next hop in `RouterOS` wire syntax.
    pub forwarding_nexthop: Option<String>,
    /// Interface used for gateway resolution.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub interface: Option<InterfaceName>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Gateway address resolved for this next hop.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// Gateway check method, including `none` and `icmp`.
    pub check_gateway: Option<GatewayCheck>,
    /// Whether the gateway check is currently succeeding.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub gw_check_ok: Option<bool>,
    /// Current gateway resolution state.
    pub gw_state: Option<String>,
    /// Route scope used to resolve this next hop.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub scope: Option<u8>,
}

/// Response row from `RouterOS` 6 `/ip/route/rule/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpRouteRuleV6 {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Policy rule action.
    pub action: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this rule is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this rule is inactive.
    pub inactive: Option<bool>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Source address selector.
    pub src_address: Option<IpPrefix>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Destination address selector.
    pub dst_address: Option<IpPrefix>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Incoming interface selector.
    pub interface: Option<InterfaceName>,
    /// Route table used for lookup.
    pub table: Option<String>,
    /// Routing mark matched by this rule.
    pub routing_mark: Option<String>,
}

/// Response row from `RouterOS` 6 `/ip/route/vrf/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpRouteVrfV6 {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Administrator comment.
    pub comment: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this VRF is disabled.
    pub disabled: Option<bool>,
    /// Routing mark identifying this VRF.
    pub routing_mark: Option<String>,
    /// Interfaces assigned to this VRF in `RouterOS` list syntax.
    pub interfaces: Option<String>,
    /// BGP next-hop policy.
    pub bgp_nexthop: Option<String>,
    /// VPN route distinguisher.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub route_distinguisher: Option<BgpRouteDistinguisher>,
    /// VPN import route-targets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub import_route_targets: Vec<BgpRouteDistinguisher>,
    /// VPN export route-targets.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub export_route_targets: Vec<BgpRouteDistinguisher>,
}

/// Response row from `/ip/route/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Route {
    /// Whether this route silently discards packets.
    #[serde(deserialize_with = "crate::optional_presence_bool")]
    pub blackhole: Option<bool>,
    /// Legacy route forwarding behavior.
    #[serde(rename = "type")]
    pub route_type: Option<RouteType>,
    /// BGP multi-exit discriminator.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bgp_med: Option<u32>,
    /// Whether the route belongs to a VPN.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub vpn: Option<bool>,

    /// Whether the route was learned through BGP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bgp: Option<bool>,
    /// Legacy AS path, preserving AS sets and sequences as reported.
    pub bgp_as_path: Option<String>,
    /// Legacy BGP origin attribute.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bgp_origin: Option<BgpOrigin>,
    /// Peer from which the route was received.
    pub received_from: Option<String>,
    /// Legacy policy routing mark.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub routing_mark: Option<RoutingTableName>,
    /// Check gateway reported by `RouterOS`.
    pub check_gateway: Option<GatewayCheck>,
    /// Ospf reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ospf: Option<bool>,
    /// Ospf metric reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ospf_metric: Option<u64>,
    /// Ospf type reported by `RouterOS`.
    pub ospf_type: Option<String>,

    /// Internal `RouterOS` row id.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Destination prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpPrefix>,
    /// Gateway value.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub gateway: Option<RouteGateway>,
    /// Immediate gateway value; blackhole routes report an empty value.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub immediate_gw: Option<RouteGateway>,
    /// Routing table.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub routing_table: Option<RoutingTableName>,
    /// Local address for connected routes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<ScopedIpAddress>,
    /// VRF interface, when reported.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf_interface: Option<InterfaceName>,
    /// Administrative distance.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub distance: Option<u32>,
    /// Scope.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub scope: Option<u32>,
    /// Target scope.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub target_scope: Option<u32>,
    /// Whether the route is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active: Option<bool>,
    /// Whether the route is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether the route is dynamic.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the route is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the route is static.
    #[serde(rename = "static", deserialize_with = "crate::optional_bool")]
    pub static_route: Option<bool>,
    /// Whether the route is connected.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub connect: Option<bool>,
    /// Whether the route came from DHCP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dhcp: Option<bool>,
    /// Whether ECMP is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ecmp: Option<bool>,
    /// Whether the route is hardware offloaded.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw_offloaded: Option<bool>,
    /// Whether hardware offload is suppressed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub suppress_hw_offload: Option<bool>,
    /// Route comment.
    #[serde(deserialize_with = "crate::api::optional_display_text")]
    pub comment: Option<String>,
    /// Resolved gateway status reported by legacy routing.
    pub gateway_status: Option<String>,
    /// Preferred source address.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub pref_src: Option<IpAddr>,
}
