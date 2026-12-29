// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/file/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveBytes;
use crate::primitives::system::RouterOsByteSize;
use crate::primitives::system::RouterOsDateTime;
use crate::primitives::system::RouterOsVersion;

/// Response row from `/file/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct File {
    /// Last modification timestamp reported by the filesystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_modified: Option<RouterOsDateTime>,
    /// Contents reported by `RouterOS`.
    #[serde(skip_serializing)]
    pub contents: Option<SensitiveBytes>,
    /// Package architecture reported by `RouterOS`.
    pub package_architecture: Option<String>,
    /// Package build time reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub package_build_time: Option<RouterOsDateTime>,
    /// Package name reported by `RouterOS`.
    pub package_name: Option<String>,
    /// Package version reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub package_version: Option<RouterOsVersion>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this file.
    pub name: Option<String>,
    #[serde(rename = "type")]
    /// Type of file stored on the router filesystem.
    pub file_type: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Creation timestamp reported by `RouterOS`.
    pub creation_time: Option<RouterOsDateTime>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Package size.
    pub size: Option<RouterOsByteSize>,
}
