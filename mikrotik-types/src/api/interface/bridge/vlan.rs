// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bridge/vlan/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/interface/bridge/vlan/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgeVlan {
    /// Ports where MVRP registration of this VLAN is forbidden.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub mvrp_forbidden: Vec<InterfaceName>,

    /// Diagnostic explaining the current row state.
    #[serde(rename = ".about")]
    pub about: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bridge interface associated with this row.
    pub bridge: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Tagged member interfaces.
    pub tagged: Vec<InterfaceName>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Untagged member interfaces.
    pub untagged: Vec<InterfaceName>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Currently active tagged member interfaces.
    pub current_tagged: Vec<InterfaceName>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Currently active untagged member interfaces.
    pub current_untagged: Vec<InterfaceName>,
    /// VLAN ID set configured on this row.
    pub vlan_ids: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    /// Comment configured on this bridge VLAN row.
    pub comment: Option<String>,
    /// Whether this row is managed internally by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub managed: Option<bool>,
}
