// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wifi/security/multi-passphrase/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;

/// An `/interface/wifi/security/multi-passphrase/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WifiMultiPassphrase {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Multi-passphrase group name.
    pub group: Option<String>,
    /// Private pre-shared key, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub passphrase: Option<SensitiveString>,
    /// Client VLAN ID assigned to this passphrase.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vlan_id: Option<u16>,
    /// Whether client isolation is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub isolation: Option<bool>,
    /// Whether this passphrase has expired.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub expired: Option<bool>,
    /// Whether the entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
