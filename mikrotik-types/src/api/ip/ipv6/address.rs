// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ipv6/address/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ipv6/address/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6Address {
    /// Preferred address lifetime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub preferred: Option<RouterOsDuration>,
    /// Valid address lifetime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub valid: Option<RouterOsDuration>,
    /// Comment reported by `RouterOS`.
    pub comment: Option<String>,
    /// From pool reported by `RouterOS`.
    pub from_pool: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// IPv6 address assigned by this row.
    pub address: Option<IpPrefix>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Actual interface selected by `RouterOS`.
    pub actual_interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Advertised addresses or link capabilities.
    pub advertise: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the IPv6 address was generated using EUI-64.
    pub eui_64: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the IPv6 address is link-local.
    pub link_local: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether duplicate address detection is disabled.
    pub no_dad: Option<bool>,
    /// Whether this address was created automatically as link-local.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub auto_link_local: Option<bool>,
    /// Whether the address is deprecated.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub deprecated: Option<bool>,
    /// Whether the address has global scope.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub global: Option<bool>,
    /// Whether the address belongs to a slave interface.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub slave: Option<bool>,
    /// Virtual routing and forwarding interface associated with the address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<InterfaceName>,
}
