// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/caps-man/aaa/print`, `/caps-man/manager/print`, `/caps-man/manager/interface/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/caps-man/aaa/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManAaa {
    /// RADIUS Called-Station-Id formatting mode.
    pub called_format: Option<String>,
    /// RADIUS MAC address formatting mode.
    pub mac_format: Option<String>,
    /// RADIUS MAC address case and separator mode.
    pub mac_mode: Option<String>,
    /// Interval between interim accounting updates.
    pub interim_update: Option<String>,
    /// How long `CAPsMAN` caches MAC authentication results.
    pub mac_caching: Option<String>,
}

/// Response row from `/caps-man/manager/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManManager {
    /// Directory containing packages offered to managed CAPs.
    pub package_path: Option<String>,
    /// Certificate authority used by the `CAPsMAN` manager.
    pub ca_certificate: Option<String>,
    /// Certificate associated with the service.
    pub certificate: Option<String>,
    /// `CAPsMAN` package upgrade policy for managed devices.
    pub upgrade_policy: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `CAPsMAN` peers must present a certificate.
    pub require_peer_certificate: Option<bool>,
}

/// Response row from `/caps-man/manager/interface/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CapsManManagerInterface {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Administrator comment on this manager interface.
    pub comment: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or `RoMON` port is forbidden.
    pub forbid: Option<bool>,
}
