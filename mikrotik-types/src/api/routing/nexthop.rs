// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/nexthop/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::GatewayCheck;

/// Response row from `/routing/nexthop/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingNexthop {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Resolved nexthop address.
    pub address: Option<String>,
    /// Address family identifier for this routing entry.
    pub afi: Option<String>,
    /// Gateway health-check method.
    pub check_gateway: Option<GatewayCheck>,
    #[serde(alias = "immediate-gw.address")]
    /// Resolved immediate gateway address.
    pub immediate_gw_address: Option<String>,
    #[serde(
        alias = "immediate-gw.interface-idx",
        deserialize_with = "crate::comma_list_from_str"
    )]
    /// Internal interface indices for the resolved immediate gateway paths.
    ///
    /// `RouterOS` returns one comma-separated value for every ECMP path.
    pub immediate_gw_interface_idx: Vec<u32>,
    #[serde(alias = "immediate-gw.weight", deserialize_with = "crate::comma_list_from_str")]
    /// Weights assigned to the resolved immediate gateway paths.
    ///
    /// `RouterOS` returns one comma-separated value for every ECMP path.
    pub immediate_gw_weight: Vec<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Route scope value.
    pub scope: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Target scope used to resolve nexthops.
    pub target_scope: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the nexthop belongs to a BGP VPN route.
    pub bgp_vpn: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether gateway checking currently succeeds.
    pub gw_check_ok: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the nexthop interface is currently usable.
    pub interface_ok: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the nexthop is currently reachable.
    pub reachable: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether nexthop resolution failed.
    pub unresolved: Option<bool>,
    /// Whether the immediate gateway discards traffic.
    #[serde(
        rename = "immediate-gw.blackhole",
        deserialize_with = "mikrotik_common::serde::optional_empty_bool"
    )]
    pub immediate_gw_blackhole: Option<bool>,
    /// Immediate-gateway flap counter.
    #[serde(
        rename = "immediate-gw.flap-count",
        deserialize_with = "mikrotik_common::serde::optional_empty_from_str"
    )]
    pub immediate_gw_flap_count: Option<u64>,
    /// Immediate-gateway MPLS label.
    #[serde(rename = "immediate-gw.mpls-label")]
    pub immediate_gw_mpls_label: Option<String>,
    /// Immediate-gateway MPLS peer identifier.
    #[serde(rename = "immediate-gw.mpls-peer-id")]
    pub immediate_gw_mpls_peer_id: Option<String>,
}
