// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wifi/cap/print`, `/interface/wifi/capsman/print`.

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/interface/wifi/cap/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceWifiCap {
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
}

/// Response row from `/interface/wifi/capsman/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceWifiCapsman {
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
}
