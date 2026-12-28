// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/nat-pmp/interfaces/print`, `/ip/nat-pmp/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/ip/nat-pmp/interfaces/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct NatPmpInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface assigned the NAT-PMP role.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Internal or external interface role.
    pub r#type: Option<String>,
    /// Forced public IP address when configured.
    pub forced_ip: Option<IpAddr>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` created this entry dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
}

/// Response row from `/ip/nat-pmp/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct NatPmp {
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
}
