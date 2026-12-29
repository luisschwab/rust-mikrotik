// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/device-mode/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/system/device-mode/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DeviceMode {
    /// Operating mode configured for this entry.
    pub mode: Option<String>,
    /// `RouterOS` versions allowed by device-mode policy.
    pub allowed_versions: Option<String>,
    /// Number of pending or failed device-mode attempts.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub attempt_count: Option<u32>,
    /// Whether bandwidth-test functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub bandwidth_test: Option<bool>,
    /// Whether container functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub container: Option<bool>,
    /// Whether email functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub email: Option<bool>,
    /// Whether fetch functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub fetch: Option<bool>,
    /// Whether the installation has been flagged.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub flagged: Option<bool>,
    /// Whether device-mode flagging is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub flagging_enabled: Option<bool>,
    /// Whether hotspot functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hotspot: Option<bool>,
    /// Whether any `RouterOS` version may be installed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub install_any_version: Option<bool>,
    /// Whether `IPsec` functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ipsec: Option<bool>,
    /// Whether L2TP functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub l2tp: Option<bool>,
    /// Whether partition functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub partitions: Option<bool>,
    /// Whether PPTP functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub pptp: Option<bool>,
    /// Whether proxy functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub proxy: Option<bool>,
    /// Whether `RoMON` functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub romon: Option<bool>,
    /// Whether `RouterBOARD` functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub routerboard: Option<bool>,
    /// Whether scheduler functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub scheduler: Option<bool>,
    /// Whether SMB functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub smb: Option<bool>,
    /// Whether packet-sniffer functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub sniffer: Option<bool>,
    /// Whether SOCKS functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub socks: Option<bool>,
    /// Whether traffic-generator functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub traffic_gen: Option<bool>,
    /// Whether `ZeroTier` functionality is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub zerotier: Option<bool>,
}
