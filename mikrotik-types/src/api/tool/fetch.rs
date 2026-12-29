// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/fetch`.

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::FetchStatus;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// Response row from a finite `/tool/fetch` transfer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct FetchProgress {
    /// Position within the progress stream.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Transfer phase or release-specific diagnostic text.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<FetchStatus>,
    /// HTTP status code when supplied by the release.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub code: Option<u16>,
    /// Downloaded amount reported by `RouterOS`, in KiB.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub downloaded: Option<u64>,
    /// Uploaded amount reported by `RouterOS`, in KiB.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uploaded: Option<u64>,
    /// Total transfer size reported by `RouterOS`, in KiB.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total: Option<u64>,
    /// Time spent in this transfer.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub duration: Option<RouterOsDuration>,
    /// Response body for user-output mode; may contain credentials or private data.
    #[serde(skip_serializing)]
    pub data: Option<SensitiveString>,
    /// Response headers may contain cookies or authentication tokens.
    #[serde(skip_serializing)]
    pub http_headers: Option<SensitiveString>,
}
