// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/identity/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/system/identity/print`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Identity {
    /// `RouterOS` system identity.
    pub name: Option<String>,
}
