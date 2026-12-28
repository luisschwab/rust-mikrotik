// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bridge/host/print`.

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/bridge/host/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgeHost {
    /// Age reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub age: Option<RouterOsDuration>,
    /// Mlag reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub mlag: Option<bool>,

    /// Internal `RouterOS` row id.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Bridge where this MAC address was learned.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Bridge member interface where this MAC address was learned.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Interface reported by `RouterOS` as the egress interface.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub on_interface: Option<InterfaceName>,
    /// Learned MAC address.
    pub mac_address: Option<MacAddress>,
    /// VLAN id, when the bridge VLAN table reports one.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vid: Option<u16>,
    /// Whether this is a local bridge/device MAC entry.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub local: Option<bool>,
    /// Whether this row is dynamic.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether this row is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether this row is external.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub external: Option<bool>,
}
