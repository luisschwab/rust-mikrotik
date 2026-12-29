// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/route/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::BgpOrigin;
use crate::primitives::BgpSessionName;
use crate::primitives::GatewayCheck;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::ScopedIpAddress;
use crate::primitives::mpls_label::MplsLabel;
use crate::primitives::routing::RouteDestination;
use crate::primitives::routing::RouteGateway;
use crate::primitives::routing::RoutingTableName;

/// Response row from `/routing/route/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingRoute {
    /// Whether the route represents an LDP address advertisement.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ldp_address: Option<bool>,
    /// Whether the route represents an LDP label mapping.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ldp_mapping: Option<bool>,
    /// Label received from the advertising peer.
    #[serde(rename = "ldp.label", deserialize_with = "crate::optional_from_str")]
    pub ldp_label: Option<MplsLabel>,
    /// Numeric peer index in the routing table.
    #[serde(rename = "ldp.peer-id", deserialize_with = "crate::optional_from_str")]
    pub ldp_peer_id: Option<u32>,
    /// Whether this route was learned through BGP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bgp: Option<bool>,
    /// Whether this is a synthesized route for a BGP originated network.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bgp_net: Option<bool>,
    /// AS path expression, preserving sequence and AS-set wire forms.
    #[serde(rename = "bgp.as-path")]
    pub bgp_as_path: Option<String>,
    /// BGP origin attribute of the learned route.
    #[serde(rename = "bgp.origin", deserialize_with = "crate::optional_from_str")]
    pub bgp_origin: Option<BgpOrigin>,
    /// Active session that installed this route.
    #[serde(rename = "bgp.session", deserialize_with = "crate::optional_from_str")]
    pub bgp_session: Option<BgpSessionName>,
    /// Whether the route belongs to a VPN.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub vpn: Option<bool>,

    /// Check gateway reported by `RouterOS`.
    pub check_gateway: Option<GatewayCheck>,
    /// Pref src reported by `RouterOS`.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub pref_src: Option<IpAddr>,
    /// Ospf reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ospf: Option<bool>,
    /// Ospf metric reported by `RouterOS`.
    #[serde(rename = "ospf.metric", deserialize_with = "crate::optional_from_str")]
    pub ospf_metric: Option<u64>,
    /// Ospf tag reported by `RouterOS`.
    #[serde(rename = "ospf.tag", deserialize_with = "crate::optional_from_str")]
    pub ospf_tag: Option<u64>,
    /// Ospf type reported by `RouterOS`.
    #[serde(rename = "ospf.type")]
    pub ospf_type: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Address family identifier for this routing entry.
    pub afi: Option<String>,
    /// Routing component that owns this route.
    pub belongs_to: Option<String>,
    /// How this route contributes to route selection.
    pub contribution: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Destination address or destination address matcher.
    pub dst_address: Option<RouteDestination>,
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    /// Configured gateway value.
    pub gateway: Option<RouteGateway>,
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    /// Resolved immediate gateway value; blackhole routes report an empty value.
    pub immediate_gw: Option<RouteGateway>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Local address associated with this row.
    pub local_address: Option<ScopedIpAddress>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Routing table name.
    pub routing_table: Option<RoutingTableName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// VRF interface associated with this route.
    pub vrf_interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Internal nexthop identifier selected for the route.
    pub nexthop_id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Administrative distance used during route selection.
    pub distance: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Route scope value.
    pub scope: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Target scope used to resolve nexthops.
    pub target_scope: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is active.
    pub active: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this route discards matching traffic.
    pub blackhole: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is a connected route.
    pub connect: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this route was learned from DHCP.
    pub dhcp: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether equal-cost multipath is active for this route.
    pub ecmp: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the route is hardware offloaded.
    pub hw_offloaded: Option<bool>,
    #[serde(rename = "static", deserialize_with = "crate::optional_bool")]
    /// Whether this is a static route.
    pub static_route: Option<bool>,
    /// Route comment.
    #[serde(deserialize_with = "crate::api::optional_display_text")]
    pub comment: Option<String>,
    /// Internal forwarding-plane pointer exposed for diagnostics.
    #[serde(rename = "debug.fwp-ptr")]
    pub debug_fwp_ptr: Option<String>,
    /// Whether the route destination is unreachable.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub unreachable: Option<bool>,
}
