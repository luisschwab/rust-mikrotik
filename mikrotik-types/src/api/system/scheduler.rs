// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/scheduler/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/system/scheduler/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Scheduler {
    /// Comment configured on the scheduler entry.
    pub comment: Option<String>,
    /// Next execution time as reported, which may omit the year or date.
    pub next_run: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Scheduler entry name.
    pub name: Option<String>,
    /// Scheduler start date.
    pub start_date: Option<String>,
    /// Scheduler start time.
    pub start_time: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Scheduler interval.
    pub interval: Option<RouterOsDuration>,
    /// Event code may embed credentials; omit it from public snapshots.
    #[serde(skip_serializing)]
    pub on_event: Option<SensitiveString>,
    #[serde(deserialize_with = "crate::comma_list")]
    /// Policy names applied to this scheduler.
    pub policy: Vec<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    /// User that owns the scheduler entry.
    pub owner: Option<String>,
    /// Number of times the scheduler entry has run.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub run_count: Option<u64>,
}
