// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bridge/mdb/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/interface/bridge/mdb/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgeMdb {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Bridge containing the multicast database entry.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Multicast group address as reported by `RouterOS`.
    pub group: Option<String>,
    /// Egress interface for the group.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub on_interface: Option<InterfaceName>,
    /// Interface configured for a static multicast entry.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// VLAN identifier associated with the group.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vid: Option<u16>,
    /// Whether the entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the entry was learned dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the entry is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Comment configured on a static multicast entry.
    pub comment: Option<String>,
}
