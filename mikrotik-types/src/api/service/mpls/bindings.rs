// SPDX-License-Identifier: MIT OR Apache-2.0

//! MPLS label mappings and LDP neighbors.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpHostOrPrefix;
use crate::primitives::mpls_label::MplsLabel;
use crate::primitives::mpls_label::MplsLdpIdentifier;
use crate::primitives::routing::RoutingTableName;

/// An LDP neighbor, including a statically configured transport.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsLdpNeighbor {
    /// Address families negotiated by this LDP session.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub used_afi: Vec<String>,
    /// Advertised addresses discovered on this neighbor.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub addresses: Vec<IpAddr>,
    /// LSR ID and label space advertised by the neighbor.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub peer: Option<MplsLdpIdentifier>,
    /// Internal row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Whether this owned configuration row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the router created this row dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the row currently lacks an active protocol or forwarding state.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Remote LDP transport address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub transport: Option<IpAddr>,
    /// Selected local transport address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_transport: Option<IpAddr>,
    /// Whether to send targeted discovery hellos.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub send_targeted: Option<bool>,
    /// Whether the neighbor session is operational.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub operational: Option<bool>,
    /// Whether the neighbor uses the passive session role.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub passive: Option<bool>,
    /// Whether the router is attempting an active session connection.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active_connect: Option<bool>,
    /// Whether the passive peer is waiting for session initialization.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub passive_wait: Option<bool>,
    /// Whether downstream label distribution is on demand.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub on_demand: Option<bool>,
    /// Whether failed initialization has throttled retries.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub throttled: Option<bool>,
    /// Whether targeted hellos are currently being sent.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub sending_targeted_hello: Option<bool>,
    /// Whether the neighbor is used by VPLS.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub vpls: Option<bool>,
    /// Maximum advertised path vector length.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub path_vector_limit: Option<u32>,
}

/// A local label mapping or legacy local binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsLocalMapping {
    /// Peers to which this local label binding was advertised.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub peers: Vec<MplsLdpIdentifier>,
    /// Advertised path text, when returned by this release.
    pub adv_path: Option<String>,
    /// Internal row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Whether this owned configuration row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the router created this row dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the row currently lacks an active protocol or forwarding state.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Destination prefix bound to this label.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpHostOrPrefix>,
    /// Numeric or named label selector.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub label: Option<MplsLabel>,
    /// Routing table of the binding.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<RoutingTableName>,
    /// Whether this legacy binding is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active: Option<bool>,
    /// Whether the router is the egress for this prefix.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub egress: Option<bool>,
    /// Whether the prefix is reachable through a gateway.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub gateway: Option<bool>,
    /// Whether the prefix is locally reachable.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub local: Option<bool>,
}

/// A remote label mapping or legacy remote binding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsRemoteMapping {
    /// The LDP neighbor advertising this binding.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub peer: Option<MplsLdpIdentifier>,
    /// Internal row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Whether this owned configuration row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the router created this row dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the row currently lacks an active protocol or forwarding state.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Destination prefix bound to this label.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpHostOrPrefix>,
    /// Numeric or named label selector.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub label: Option<MplsLabel>,
    /// Routing table of the binding.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<RoutingTableName>,
    /// Whether this legacy binding is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active: Option<bool>,
    /// Address of the label forwarding next hop.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub nexthop: Option<IpAddr>,
    /// Forwarding path text when supplied by the router.
    pub path: Option<String>,
}
