// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/hotspot/walled-garden/print`, `/ip/hotspot/walled-garden/ip/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ip/hotspot/walled-garden/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HotspotWalledGarden {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rule action.
    pub action: Option<String>,
    /// Destination hostname pattern.
    pub dst_host: Option<String>,
    /// Destination port or range.
    pub dst_port: Option<String>,
    /// HTTP method constraint.
    pub method: Option<String>,
    /// HTTP path constraint.
    pub path: Option<String>,
    /// Hotspot server scope.
    pub server: Option<String>,
    /// Source address constraint.
    pub src_address: Option<String>,
    /// Number of rule hits.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hits: Option<u64>,
    /// Whether `RouterOS` generated the rule.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// Response row from `/ip/hotspot/walled-garden/ip/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HotspotWalledGardenIpRule {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Action applied to matched traffic.
    pub action: Option<String>,
    /// Destination IP address or prefix.
    pub dst_address: Option<String>,
    /// Destination address list name.
    pub dst_address_list: Option<String>,
    /// Destination host pattern.
    pub dst_host: Option<String>,
    /// Destination port or range.
    pub dst_port: Option<String>,
    /// IP protocol constraint.
    pub protocol: Option<String>,
    /// Hotspot server scope.
    pub server: Option<String>,
    /// Source IP address or prefix.
    pub src_address: Option<String>,
    /// Source address list name.
    pub src_address_list: Option<String>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` considers the rule invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
