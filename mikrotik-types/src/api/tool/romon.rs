// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/romon/print`, `/tool/romon/port/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;

/// Response row from `/tool/romon/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Romon {
    /// Configured authentication secrets, retained privately even when explicitly empty.
    #[serde(skip_serializing)]
    pub secrets: Option<SensitiveString>,
    /// Internal `RouterOS` row ID.
    pub id: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
    /// Effective `RoMON` identifier currently in use.
    pub current_id: Option<String>,
}

/// Response row from `/tool/romon/port/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RomonPort {
    /// Configured authentication secrets, retained privately even when explicitly empty.
    #[serde(skip_serializing)]
    pub secrets: Option<SensitiveString>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Diagnostic explaining port availability, including device-mode restrictions.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// `RoMON` path cost for this port.
    pub cost: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or `RoMON` port is forbidden.
    pub forbid: Option<bool>,
}
