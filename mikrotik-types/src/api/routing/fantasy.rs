// SPDX-License-Identifier: MIT OR Apache-2.0

//! Locally generated routing test entries.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::routing::RouteGateway;

/// A `/routing/fantasy/print` row configuring synthetic routes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingFantasy {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Administrator-assigned generator name.
    pub name: Option<String>,
    /// Starting destination address before applying the prefix length.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpAddr>,
    /// Destination prefix length.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix_length: Option<u8>,
    /// Route next hop in `RouterOS` gateway syntax.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub gateway: Option<RouteGateway>,
    /// Number of synthetic routes to generate.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub count: Option<u32>,
    /// Whether the generator is invalid in its current state.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether generation is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
