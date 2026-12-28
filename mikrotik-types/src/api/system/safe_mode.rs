// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/safe-mode/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/safe-mode/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SafeMode {
    /// `RouterOS` `current` field.
    #[serde(rename = "current")]
    pub current: Option<String>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// Session type holding safe mode, such as `api`. Absent when safe mode is off.
    pub owner: Option<String>,
    /// Account holding safe mode. Absent when safe mode is off.
    pub user: Option<String>,
}
