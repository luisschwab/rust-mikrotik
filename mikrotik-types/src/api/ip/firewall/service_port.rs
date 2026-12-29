// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/firewall/service-port/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/firewall/service-port/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct FirewallServicePort {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this firewall service port.
    pub name: Option<String>,
    /// Known LAN ports in this map.
    pub ports: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Timeout used by the SIP firewall service helper.
    pub sip_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the SIP helper allows direct media negotiation.
    pub sip_direct_media: Option<bool>,
}
