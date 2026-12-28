// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/lte/settings/print`, `/interface/lte/apn/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/interface/lte/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceLteSettings {
    /// `RouterOS` `esim-channel` field.
    #[serde(rename = "esim-channel")]
    pub esim_channel: Option<String>,
    /// `RouterOS` `firmware-path` field.
    #[serde(rename = "firmware-path")]
    pub firmware_path: Option<String>,
    /// `RouterOS` `link-recovery-timer` field.
    #[serde(rename = "link-recovery-timer")]
    pub link_recovery_timer: Option<String>,
    /// `RouterOS` `mode` field.
    #[serde(rename = "mode")]
    pub mode: Option<String>,
}

/// Response row from `/interface/lte/apn/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct LteApn {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this lte apn.
    pub name: Option<String>,
    /// Access point name used by the LTE profile.
    pub apn: Option<String>,
    /// Authentication method used by this entry.
    pub authentication: Option<String>,
    /// IP stack mode requested by the LTE profile.
    pub ip_type: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Administrative distance for installed default routes.
    pub default_route_distance: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether a default route is installed from this configuration.
    pub add_default_route: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the LTE modem network-provided APN is used.
    pub use_network_apn: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether DNS servers learned from the peer are used.
    pub use_peer_dns: Option<bool>,
    /// User-supplied APN profile comment.
    pub comment: Option<String>,
}
