// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/console/settings/print`.

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/console/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ConsoleSettings {
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether console output sanitizes item names.
    pub sanitize_names: Option<bool>,
    /// Whether script failures are written to the console log.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub log_script_errors: Option<bool>,
    /// Console tab width.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tab_width: Option<u8>,
}
