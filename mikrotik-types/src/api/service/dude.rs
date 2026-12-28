// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/dude` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/dude/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Dude {
    /// Directory used for The Dude's persistent data.
    pub data_directory: Option<String>,
    /// Whether The Dude server is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// Current The Dude server state.
    pub status: Option<String>,
}

/// Built-in device type returned by `/dude/device-type/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DudeDeviceType {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Identifier of the next built-in device type.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Device type name.
    pub name: Option<String>,
}

/// Built-in notification returned by `/dude/notification/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DudeNotification {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Notification name.
    pub name: Option<String>,
}

/// Built-in service probe returned by `/dude/probe/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DudeProbe {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Probe name.
    pub name: Option<String>,
}

/// Response row from `/dude/device/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DudeDevice {
    /// Internal `RouterOS` object ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Administrator-assigned definition name.
    pub name: Option<String>,
}

/// Response row from `/dude/service/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DudeService {
    /// Internal `RouterOS` object ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Administrator-assigned definition name.
    pub name: Option<String>,
}

/// Empty settings row returned by `/dude/settings/print` on a fresh server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DudeSettings {}
