// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/clock/manual/print`, `/system/clock/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::UtcOffset;
use crate::primitives::system::RouterOsDate;
use crate::primitives::system::RouterOsTime;
use crate::primitives::system::RouterOsTimeZoneOffset;

/// Response row from `/system/clock/manual/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemClockManual {
    /// `RouterOS` `dst-delta` field.
    #[serde(rename = "dst-delta", deserialize_with = "crate::optional_from_str")]
    pub dst_delta: Option<UtcOffset>,
    /// `RouterOS` `dst-end` field.
    #[serde(rename = "dst-end")]
    pub dst_end: Option<String>,
    /// `RouterOS` `dst-start` field.
    #[serde(rename = "dst-start")]
    pub dst_start: Option<String>,
    /// `RouterOS` `time-zone` field.
    #[serde(rename = "time-zone", deserialize_with = "crate::optional_from_str")]
    pub time_zone: Option<UtcOffset>,
}

/// Response row from `/system/clock/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Clock {
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Current router calendar date.
    pub date: Option<RouterOsDate>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Time value associated with this entry.
    pub time: Option<RouterOsTime>,
    /// Configured IANA time zone name.
    pub time_zone_name: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Current clock offset from GMT.
    pub gmt_offset: Option<RouterOsTimeZoneOffset>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether daylight saving time is currently active.
    pub dst_active: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` automatically detects the time zone.
    pub time_zone_autodetect: Option<bool>,
}
