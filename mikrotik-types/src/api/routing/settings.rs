// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/settings/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::system::RouterOsDuration;

/// Response row from `/routing/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingSettings {
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether routing runs in a single process.
    pub single_process: Option<bool>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interval between gateway ping checks.
    pub check_gateway_ping_interval: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Timeout for gateway ping checks.
    pub check_gateway_ping_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of gateway pings used by each check.
    pub check_gateway_ping_count: Option<u32>,
    #[serde(deserialize_with = "crate::comma_list")]
    /// Enabled routing policy rule sources.
    pub policy_rules: Vec<String>,
}
