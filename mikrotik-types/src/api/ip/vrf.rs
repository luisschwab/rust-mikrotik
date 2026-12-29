// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/vrf/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ip/vrf/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Vrf {
    /// Comment reported by `RouterOS`.
    pub comment: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this vrf.
    pub name: Option<String>,
    /// Interfaces assigned to the VRF.
    pub interfaces: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is built in to `RouterOS`.
    pub builtin: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
}
