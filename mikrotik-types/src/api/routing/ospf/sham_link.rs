// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/ospf/sham-link/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// A `RouterOS` 6 `/routing/ospf/sham-link/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfShamLinkV6 {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// OSPF area containing the sham link.
    pub area: Option<String>,
    /// Local sham-link address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub src_address: Option<IpAddr>,
    /// Remote sham-link address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpAddr>,
    /// Link cost.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cost: Option<u32>,
    /// Whether missing configuration makes the link invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether the sham link is currently up.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub up: Option<bool>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
