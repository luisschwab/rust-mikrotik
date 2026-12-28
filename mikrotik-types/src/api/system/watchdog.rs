// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/watchdog/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::system::RouterOsDuration;

/// Response row from `/system/watchdog/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Watchdog {
    /// No ping delay reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub no_ping_delay: Option<RouterOsDuration>,

    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the watchdog timer is enabled.
    pub watchdog_timer: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether watchdog support output files are sent automatically.
    pub auto_send_supout: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether automatic support output generation is enabled.
    pub automatic_supout: Option<bool>,
    /// Address monitored by the watchdog.
    pub watch_address: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Delay before watchdog ping checks start after boot.
    pub ping_start_after_boot: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Timeout used by watchdog ping checks.
    pub ping_timeout: Option<RouterOsDuration>,
}
