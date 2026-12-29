// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/firewall/address-list/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDateTime;

/// Response row from `/ip/firewall/address-list/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct FirewallAddressListEntry {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// List name.
    pub list: Option<String>,
    /// Address or prefix included in the firewall address list.
    pub address: Option<String>,
    /// Comment configured on this firewall address list entry.
    pub comment: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Creation timestamp reported by `RouterOS`.
    pub creation_time: Option<RouterOsDateTime>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    /// Lifetime associated with the address-list entry.
    pub timeout: Option<String>,
}
