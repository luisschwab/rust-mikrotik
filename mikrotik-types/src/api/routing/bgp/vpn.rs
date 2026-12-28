// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bgp/vpls/print`, `/routing/bgp/evpn/print`, `/routing/bgp/vpn/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::BgpRouteDistinguisher;
use crate::primitives::routing::RoutingTableName;

/// MPLS VPN label allocation scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BgpLabelAllocationPolicy {
    /// Allocate one label for each exported prefix.
    PerPrefix,
    /// Allocate one label for the entire VRF.
    PerVrf,
}

/// Response row from `/routing/bgp/vpls/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpVpls {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured profile name.
    pub name: Option<String>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make the profile inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// VPN route distinguisher.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rd: Option<BgpRouteDistinguisher>,
    /// Local site identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub site_id: Option<u32>,
    /// Spanning-tree cost of the generated bridge port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge_cost: Option<u32>,
    /// Referenced routing table.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<RoutingTableName>,
}

/// Response row from `/routing/bgp/evpn/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpEvpn {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured profile name.
    pub name: Option<String>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make the profile inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Dependency diagnostic emitted by `RouterOS`.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Next row identifier emitted by lifecycle updates.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Referenced BGP instance name.
    pub instance: Option<String>,
    /// VPN route distinguisher.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rd: Option<BgpRouteDistinguisher>,
    /// VXLAN network identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vni: Option<u32>,
    /// Referenced routing table.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<RoutingTableName>,
}

/// Response row from `/routing/bgp/vpn/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpVpn {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Configured profile name.
    pub name: Option<String>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make the profile inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Dependency diagnostic emitted by `RouterOS`.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Next row identifier emitted by lifecycle updates.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Referenced BGP instance name.
    pub instance: Option<String>,
    /// VPN route distinguisher.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub route_distinguisher: Option<BgpRouteDistinguisher>,
    /// Label allocation policy.
    pub label_allocation_policy: Option<BgpLabelAllocationPolicy>,
    /// Route targets attached to exported VPN routes.
    #[serde(rename = "export.route-targets", deserialize_with = "crate::comma_list_from_str")]
    pub export_route_targets: Vec<BgpRouteDistinguisher>,
    /// Referenced routing table.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<RoutingTableName>,
}
