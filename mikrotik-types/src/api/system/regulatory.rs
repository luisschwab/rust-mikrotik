// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/regulatory/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/system/regulatory/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemRegulatory {
    /// `RouterOS` `fcc` field.
    #[serde(rename = "fcc")]
    pub fcc: Option<String>,
}
