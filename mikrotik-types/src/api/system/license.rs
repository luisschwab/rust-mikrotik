// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/license/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/system/license/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct License {
    /// Additional licensed features.
    pub features: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// `RouterOS` license level.
    pub nlevel: Option<u8>,
    /// `RouterOS` software ID.
    pub software_id: Option<String>,
    /// Legacy license level.
    pub level: Option<String>,
    /// System identifier bound to the license.
    pub system_id: Option<String>,
}
