// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/list/print`, `/interface/list/member/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/interface/list/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct InterfaceList {
    /// Interface lists included by this list.
    #[serde(deserialize_with = "crate::comma_list")]
    pub include: Vec<String>,
    /// Exclude reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list")]
    pub exclude: Vec<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this interface list.
    pub name: Option<String>,
    /// Comment configured on this interface list.
    pub comment: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is built in to `RouterOS`.
    pub builtin: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
}

/// Response row from `/interface/list/member/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct InterfaceListMember {
    /// Comment configured on the interface-list membership.
    pub comment: Option<String>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// List name.
    pub list: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
}
