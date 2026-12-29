// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/mpls/interface/print`, `/mpls/print`, `/mpls/settings/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/mpls/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MplsInterface {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row ID in the configured list order, when reported.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// User-supplied comment.
    #[serde(rename = "comment")]
    pub comment: Option<String>,
    /// `RouterOS` `default` field.
    #[serde(rename = "default", deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `interface` field.
    #[serde(rename = "interface", deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// `RouterOS` `mpls-mtu` field.
    #[serde(rename = "mpls-mtu", deserialize_with = "crate::optional_from_str")]
    pub mpls_mtu: Option<u32>,
}

/// Response row from `/mpls/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Mpls {
    /// Whether MPLS forwarding can use the fast path.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_fast_path: Option<bool>,
    /// Label allocation range as reported by `RouterOS`.
    pub dynamic_label_range: Option<String>,
    /// Whether MPLS propagates packet TTL values.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub propagate_ttl: Option<bool>,
}

/// Response row from `/mpls/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MplsSettings {
    /// MPLS label range reserved for dynamically allocated labels.
    pub dynamic_label_range: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes forwarded through MPLS fast path.
    pub mpls_fast_path_bytes: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets forwarded through MPLS fast path.
    pub mpls_fast_path_packets: Option<u64>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether fast path forwarding is allowed.
    pub allow_fast_path: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether MPLS propagates packet TTL values.
    pub propagate_ttl: Option<bool>,
}
