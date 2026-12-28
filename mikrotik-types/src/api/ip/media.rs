// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/media/settings/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/ip/media/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpMediaSettings {
    /// Filenames used as media thumbnails; an empty wire list disables overrides.
    #[serde(deserialize_with = "crate::comma_list")]
    pub thumbnails: Vec<String>,
}
