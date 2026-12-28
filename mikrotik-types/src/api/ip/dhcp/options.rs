// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dhcp-server/option/print`, `/ip/dhcp-server/option/sets/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ip/dhcp-server/option/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpServerOption {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Option name.
    pub name: Option<String>,
    /// DHCP option code.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub code: Option<u8>,
    /// Configured value expression.
    pub value: Option<String>,
    /// Encoded option bytes reported by `RouterOS`.
    pub raw_value: Option<String>,
    /// User-supplied comment where supported.
    pub comment: Option<String>,
}

/// Response row from `/ip/dhcp-server/option/sets/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DhcpServerOptionSet {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Option set name.
    pub name: Option<String>,
    /// Comma-separated option names in this set.
    pub options: Option<String>,
    /// User-supplied comment where supported.
    pub comment: Option<String>,
}
