// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/history/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDateTime;

/// Response row from `/system/history/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HistoryEntry {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Action configured for this row.
    pub action: Option<String>,
    /// User or process that made the recorded configuration change.
    pub by: Option<String>,
    /// Policy names applied to this history entry.
    pub policy: Option<String>,
    /// Private redo command text, which can contain configuration credentials.
    #[serde(skip_serializing)]
    pub redo: Option<SensitiveString>,
    /// Private undo command text, which can contain configuration credentials.
    #[serde(skip_serializing)]
    pub undo: Option<SensitiveString>,
    /// Trace information recorded for this entry.
    pub trace: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Time value associated with this entry.
    pub time: Option<RouterOsDateTime>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the history entry can be undone.
    pub undoable: Option<bool>,
}
