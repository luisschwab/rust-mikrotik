// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/leds/settings/print`, `/system/leds/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/system/leds/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemLedsSettings {
    /// `RouterOS` `all-leds-off` field.
    #[serde(rename = "all-leds-off")]
    pub all_leds_off: Option<String>,
}

/// Response row from `/system/leds/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Led {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    /// LEDs controlled by this row.
    pub leds: Option<String>,
    #[serde(rename = "type")]
    /// LED behavior type.
    pub led_type: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
}
