// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/disk/format`, `/disk/format-drive`, `/disk/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Progress row emitted by `/disk/format` or legacy `/disk/format-drive`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DiskFormatProgress {
    /// Output section emitted while the terminal-style progress display is updated.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Native filesystem creation output; verify completion through `/disk/print`.
    pub output: Option<String>,
    /// Legacy filesystem formatting percentage, returned as a decimal integer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub formatted: Option<u8>,
}
