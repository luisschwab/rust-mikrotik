// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bgp/network/print`, `/routing/bgp/aggregate/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;

/// A `RouterOS` 6 `/routing/bgp/network/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingBgpNetworkV6 {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Advertised address prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub network: Option<IpPrefix>,
    /// Whether a matching route is required.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub synchronize: Option<bool>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make this entry invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// A `RouterOS` 6 `/routing/bgp/aggregate/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingBgpAggregateV6 {
    /// Filter selecting routes advertised for this aggregate.
    pub advertise_filter: Option<String>,
    /// Filter deriving aggregate route attributes.
    pub attribute_filter: Option<String>,
    /// Filter selecting contributing routes to suppress.
    pub suppress_filter: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Parent BGP instance.
    pub instance: Option<String>,
    /// Aggregate address prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix: Option<IpPrefix>,
    /// Whether the aggregate currently has an active contribution.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub active: Option<bool>,
    /// Whether only the aggregate route is advertised.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub summary_only: Option<bool>,
    /// Whether IGP routes can contribute to the aggregate.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub include_igp: Option<bool>,
    /// `RouterOS` attribute inheritance mode.
    pub inherit_attributes: Option<String>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make this entry invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
