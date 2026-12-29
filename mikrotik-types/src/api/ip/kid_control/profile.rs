// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/kid-control/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ip/kid-control/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct KidControl {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Profile name.
    pub name: Option<String>,
    /// Whether the profile is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether the profile is temporarily paused.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub paused: Option<bool>,
    /// Monday access window in the original `RouterOS` syntax.
    pub mon: Option<String>,
    /// Tuesday access window in the original `RouterOS` syntax.
    pub tue: Option<String>,
    /// Wednesday access window in the original `RouterOS` syntax.
    pub wed: Option<String>,
    /// Thursday access window in the original `RouterOS` syntax.
    pub thu: Option<String>,
    /// Friday access window in the original `RouterOS` syntax.
    pub fri: Option<String>,
    /// Saturday access window in the original `RouterOS` syntax.
    pub sat: Option<String>,
    /// Sunday access window in the original `RouterOS` syntax.
    pub sun: Option<String>,
    /// Monday time-usage limit in the original `RouterOS` syntax.
    pub tur_mon: Option<String>,
    /// Tuesday time-usage limit in the original `RouterOS` syntax.
    pub tur_tue: Option<String>,
    /// Wednesday time-usage limit in the original `RouterOS` syntax.
    pub tur_wed: Option<String>,
    /// Thursday time-usage limit in the original `RouterOS` syntax.
    pub tur_thu: Option<String>,
    /// Friday time-usage limit in the original `RouterOS` syntax.
    pub tur_fri: Option<String>,
    /// Saturday time-usage limit in the original `RouterOS` syntax.
    pub tur_sat: Option<String>,
    /// Sunday time-usage limit in the original `RouterOS` syntax.
    pub tur_sun: Option<String>,
    /// Bandwidth limit in the original `RouterOS` syntax.
    pub rate_limit: Option<String>,
}
