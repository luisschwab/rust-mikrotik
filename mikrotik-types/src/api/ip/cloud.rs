// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/cloud/advanced/print`, `/ip/cloud/back-to-home-file/settings/print`, `/ip/cloud/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/ip/cloud/advanced/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpCloudAdvanced {
    /// `RouterOS` `use-local-address` field.
    #[serde(rename = "use-local-address", deserialize_with = "crate::optional_bool")]
    pub use_local_address: Option<bool>,
}

/// Response row from `/ip/cloud/back-to-home-file/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpCloudBackToHomeFileSettings {
    /// `RouterOS` `certificate` field.
    #[serde(rename = "certificate")]
    pub certificate: Option<String>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
}

/// Response row from `/ip/cloud/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpCloud {
    /// Assigned cloud DNS name.
    pub dns_name: Option<String>,
    /// Current cloud update status.
    pub status: Option<String>,
    /// Cloud service warning.
    pub warning: Option<String>,

    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Public address detected by `MikroTik` cloud.
    pub public_address: Option<IpAddr>,
    /// Interval between `MikroTik` cloud DDNS updates.
    pub ddns_update_interval: Option<String>,
    /// Whether `MikroTik` cloud updates the router clock.
    pub update_time: Option<String>,
    /// `MikroTik` cloud DDNS policy, including the `auto` mode.
    pub ddns_enabled: Option<String>,
    /// Back to Home VPN cloud-service state.
    pub back_to_home_vpn: Option<String>,
}
