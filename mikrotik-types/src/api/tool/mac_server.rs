// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/mac-server/mac-winbox/print`, `/tool/mac-server/print`, `/tool/mac-server/ping/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/tool/mac-server/mac-winbox/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolMacServerMacWinbox {
    /// `RouterOS` `allowed-interface-list` field.
    #[serde(rename = "allowed-interface-list")]
    pub allowed_interface_list: Option<String>,
}

/// Response row from `/tool/mac-server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolMacServer {
    /// `RouterOS` `allowed-interface-list` field.
    #[serde(rename = "allowed-interface-list")]
    pub allowed_interface_list: Option<String>,
}

/// Response row from `/tool/mac-server/print` and related allowed-list menus.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MacServer {
    /// Interface list allowed to use the MAC server.
    pub allowed_interface_list: Option<String>,
}

/// Response row from `/tool/mac-server/ping/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MacServerPing {
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
}
