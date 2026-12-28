// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/disk/test`.

use alloc::string::String;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::api::service::DiskTestSequence;
use crate::primitives::RouterOsByteSize;

/// Direction of a disk performance test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiskTestDirection {
    /// Read existing disk data.
    Read,
    /// Write disk data.
    Write,
}

/// Access pattern selected for disk performance testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiskTestPattern {
    /// Access successive blocks.
    Sequential,
    /// Access randomly selected blocks.
    Random,
}

impl FromStr for DiskTestPattern {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sequential" => Ok(Self::Sequential),
            "random" => Ok(Self::Random),
            _ => Err("disk test pattern must be sequential or random"),
        }
    }
}
impl DiskTestPattern {
    /// Exact wire spelling of the selected native access pattern.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sequential => "sequential",
            Self::Random => "random",
        }
    }
}

/// Storage layer selected for disk performance testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiskTestKind {
    /// Access the block device directly.
    Device,
    /// Access its filesystem.
    Filesystem,
}

/// One native `/disk/test` performance or aggregate progress row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DiskTestProgress {
    /// Terminal-style response section ordinal.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Test block size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bsize: Option<RouterOsByteSize>,
    /// Bytes processed by this observation.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<RouterOsByteSize>,
    /// Selected test direction.
    pub dir: Option<DiskTestDirection>,
    /// Native slot name of the disk being tested.
    pub disk: Option<String>,
    /// Completed I/O operations per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub iops: Option<u64>,
    /// Selected disk access pattern.
    pub pattern: Option<DiskTestPattern>,
    /// Native throughput in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rate: Option<u64>,
    /// Sample ordinal or aggregate total.
    pub seq: Option<DiskTestSequence>,
    /// Native progress text; may be absent on individual samples.
    pub state: Option<String>,
    /// Native worker index.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub thread: Option<u32>,
    /// Selected storage layer.
    #[serde(rename = "type")]
    pub kind: Option<DiskTestKind>,
}
