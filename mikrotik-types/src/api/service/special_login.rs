// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serial login routing configuration, independent of physical port activity.

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::serial::SerialPortReference;
use crate::primitives::user::RouterOsUserName;

/// A `/special-login/print` row, mapping an account name to serial login settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SpecialLogin {
    /// Internal row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row in the configured order, when returned.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Configured account reference, which can exist before the account is created.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub user: Option<RouterOsUserName>,
    /// Selected serial port, including the explicit unassigned sentinel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<SerialPortReference>,
    /// Serial channel selected by the configuration.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub channel: Option<u32>,
    /// Whether this login route is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
