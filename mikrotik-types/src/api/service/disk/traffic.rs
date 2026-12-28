// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/disk/monitor-traffic`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::RouterOsDuration;

/// One-shot `/disk/monitor-traffic` reply, distinct from persisted disk configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DiskTraffic {
    /// Native active time reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub active_time: Option<RouterOsDuration>,
    /// Native discard bytes reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_bytes: Option<u64>,
    /// Native discard merges reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_merges: Option<u64>,
    /// Native discard ops reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_ops: Option<u64>,
    /// Native discard time reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_time: Option<RouterOsDuration>,
    /// Native flush ops reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub flush_ops: Option<u64>,
    /// Native flush time reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub flush_time: Option<RouterOsDuration>,
    /// Native in flight ops reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_flight_ops: Option<u64>,
    /// Native io errors reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub io_errors: Option<u64>,
    /// Native io ops reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub io_ops: Option<u64>,
    /// Native read bytes reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_bytes: Option<u64>,
    /// Native read merges reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_merges: Option<u64>,
    /// Native read ops reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_ops: Option<u64>,
    /// Native read ops per second reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_ops_per_second: Option<u64>,
    /// Native read rate reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_rate: Option<u64>,
    /// Native read time reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_time: Option<RouterOsDuration>,
    /// Native slot reported by the selected disk.
    pub slot: Option<String>,
    /// Native wait time reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub wait_time: Option<RouterOsDuration>,
    /// Native write bytes reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_bytes: Option<u64>,
    /// Native write merges reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_merges: Option<u64>,
    /// Native write ops reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_ops: Option<u64>,
    /// Native write ops per second reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_ops_per_second: Option<u64>,
    /// Native write rate reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_rate: Option<u64>,
    /// Native write time reported by the selected disk.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_time: Option<RouterOsDuration>,
}
