// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/ospf/network/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;

/// A `RouterOS` 6 `/routing/ospf/network/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfNetworkV6 {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Selected OSPF area.
    pub area: Option<String>,
    /// Matched address prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub network: Option<IpPrefix>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make this entry invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
