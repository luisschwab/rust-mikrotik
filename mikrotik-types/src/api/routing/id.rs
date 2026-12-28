// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/id/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::routing::RoutingTableName;

/// Response row from `/routing/id/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingId {
    /// Operator comment.
    pub comment: Option<String>,
    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Id reported by `RouterOS`.
    #[serde(rename = "id", deserialize_with = "crate::optional_from_str")]
    pub router_id: Option<IpAddr>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this routing id.
    pub name: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Dynamically selected routing ID.
    pub dynamic_id: Option<IpAddr>,
    /// Policy for selecting a dynamic routing ID.
    pub select_dynamic_id: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// VRF name.
    pub select_from_vrf: Option<RoutingTableName>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is inactive.
    pub inactive: Option<bool>,
}
