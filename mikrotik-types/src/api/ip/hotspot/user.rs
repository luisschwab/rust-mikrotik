// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/hotspot/user/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/hotspot/user/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HotspotUser {
    /// Maximum cumulative session uptime allowed for this user.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub limit_uptime: Option<RouterOsDuration>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this hotspot user.
    pub name: Option<String>,
    /// Comment configured on this hotspot user.
    pub comment: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes received by the hotspot user.
    pub bytes_in: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Bytes transmitted by the hotspot user.
    pub bytes_out: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets received by the hotspot user.
    pub packets_in: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Packets transmitted by the hotspot user.
    pub packets_out: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Uptime of this hotspot user session.
    pub uptime: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    /// Hotspot user password returned by the API.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
    /// Hotspot profile assigned to the user.
    pub profile: Option<String>,
    /// Hotspot server assigned to the user.
    pub server: Option<String>,
}
