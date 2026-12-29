// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/detect-internet/state/print`, `/interface/detect-internet/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/detect-internet/state/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceDetectInternetState {
    /// Cloud round-trip time or status.
    #[serde(rename = "cloud-rtt")]
    pub cloud_rtt: Option<String>,
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `state` field.
    #[serde(rename = "state")]
    pub state: Option<String>,
    /// `RouterOS` `state-change-time` field.
    #[serde(rename = "state-change-time")]
    pub state_change_time: Option<String>,
}

/// Response row from `/interface/detect-internet/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DetectInternet {
    /// Interface list used by Detect Internet probing.
    pub detect_interface_list: Option<String>,
    /// Interface list classified as Internet-facing.
    pub internet_interface_list: Option<String>,
    /// Interface list classified as LAN-facing.
    pub lan_interface_list: Option<String>,
    /// Interface list classified as WAN-facing.
    pub wan_interface_list: Option<String>,
    /// Interval between Detect Internet probes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub request_interval: Option<RouterOsDuration>,
}
