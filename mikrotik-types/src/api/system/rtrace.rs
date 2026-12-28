// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/rtrace/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/system/rtrace/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemRtrace {
    /// `RouterOS` `state` field.
    #[serde(rename = "state")]
    pub state: Option<String>,
}
