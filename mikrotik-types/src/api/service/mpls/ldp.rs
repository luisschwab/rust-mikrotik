// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/mpls/ldp` menu family.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpHostOrPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/mpls/ldp/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MplsLdp {
    /// Internal `RouterOS` row ID on releases with multiple LDP instances.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// User-supplied comment.
    #[serde(rename = "comment")]
    pub comment: Option<String>,
    /// Whether the instance is disabled.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the instance is inactive.
    #[serde(rename = "inactive", deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Transport address list on releases with multiple LDP instances.
    #[serde(rename = "transport-addresses")]
    pub transport_addresses: Option<String>,
    /// `RouterOS` `distribute-for-default-route` field.
    #[serde(rename = "distribute-for-default-route")]
    pub distribute_for_default_route: Option<String>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// `RouterOS` `hop-limit` field.
    #[serde(rename = "hop-limit")]
    pub hop_limit: Option<String>,
    /// `RouterOS` `loop-detect` field.
    #[serde(rename = "loop-detect")]
    pub loop_detect: Option<String>,
    /// `RouterOS` `lsr-id` field.
    #[serde(rename = "lsr-id")]
    pub lsr_id: Option<String>,
    /// `RouterOS` `path-vector-limit` field.
    #[serde(rename = "path-vector-limit")]
    pub path_vector_limit: Option<String>,
    /// `RouterOS` `transport-address` field.
    #[serde(rename = "transport-address")]
    pub transport_address: Option<String>,
    /// `RouterOS` `use-explicit-null` field.
    #[serde(rename = "use-explicit-null")]
    pub use_explicit_null: Option<String>,
}

/// A `/mpls/ldp/interface/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsLdpInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface used for LDP discovery.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Whether neighbors discovered without manual configuration are accepted.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub accept_dynamic_neighbors: Option<bool>,
    /// Hello packet interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hello_interval: Option<RouterOsDuration>,
    /// Neighbor hold time.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hold_time: Option<RouterOsDuration>,
    /// LDP transport address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub transport_address: Option<IpAddr>,
    /// Whether a missing dependency makes this row invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// A `/mpls/ldp/accept-filter/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsLdpAcceptFilter {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row ID in the configured list order, when reported.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Matched label prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix: Option<IpHostOrPrefix>,
    /// Neighbor selector, including the `all` sentinel.
    pub neighbor: Option<String>,
    /// Whether the matched prefix is accepted.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub accept: Option<bool>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// A `/mpls/ldp/advertise-filter/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsLdpAdvertiseFilter {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row ID in the configured list order, when reported.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Matched label prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix: Option<IpHostOrPrefix>,
    /// Neighbor selector, including the `all` sentinel.
    pub neighbor: Option<String>,
    /// Whether the matched prefix is advertised.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub advertise: Option<bool>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
