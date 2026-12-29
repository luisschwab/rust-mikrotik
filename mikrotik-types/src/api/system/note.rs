// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/note/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/system/note/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Note {
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the note is shown at CLI login.
    pub show_at_cli_login: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the note is shown at login.
    pub show_at_login: Option<bool>,
    /// Text displayed as the system note.
    pub note: Option<String>,
}
