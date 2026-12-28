// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/table/print`.

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::routing::RoutingTableName;

/// Response row from `/routing/table/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingTable {
    /// Whether this table installs routes in the forwarding information base.
    #[serde(deserialize_with = "crate::optional_presence_bool")]
    pub fib: Option<bool>,
    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this routing table.
    pub name: Option<RoutingTableName>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
}
