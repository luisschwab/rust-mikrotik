// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ppp/aaa/print`, `/ppp/profile/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ppp/aaa/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PppAaa {
    /// Interval between interim accounting updates.
    pub interim_update: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether accounting is enabled.
    pub accounting: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether IPv6 traffic is included in PPP accounting.
    pub enable_ipv6_accounting: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether PPP uses circuit-id in the NAS-Port-Id attribute.
    pub use_circuit_id_in_nas_port_id: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether RADIUS integration is enabled for this row.
    pub use_radius: Option<bool>,
}

/// Response row from `/ppp/profile/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PppProfile {
    /// Firewall address-list name, or an explicit empty value when unconfigured.
    pub address_list: Option<String>,
    /// Comment configured on the PPP profile.
    pub comment: Option<String>,
    /// DNS servers assigned to clients using this profile.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub dns_server: Vec<IpAddr>,
    /// `RouterOS` receive/transmit rate and optional burst policy expression.
    pub rate_limit: Option<String>,
    /// Disconnect script; excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub on_down: Option<SensitiveString>,
    /// Connect script; excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub on_up: Option<SensitiveString>,
    /// Bridge assigned to sessions using this profile.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bridge: Option<InterfaceName>,
    /// Remote ipv6 prefix pool reported by `RouterOS`.
    pub remote_ipv6_prefix_pool: Option<String>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this ppp profile.
    pub name: Option<String>,
    /// Bridge learning mode used by the PPP profile.
    pub bridge_learning: Option<String>,
    /// TCP MSS adjustment mode used by the PPP profile.
    pub change_tcp_mss: Option<String>,
    /// Whether only one PPP session is allowed for the same user.
    pub only_one: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    /// Compression inheritance policy used by the PPP profile.
    pub use_compression: Option<String>,
    /// Encryption inheritance policy used by the PPP profile.
    pub use_encryption: Option<String>,
    /// IPv6 inheritance policy used by the PPP profile.
    pub use_ipv6: Option<String>,
    /// MPLS inheritance policy used by the PPP profile.
    pub use_mpls: Option<String>,
    /// `UPnP` inheritance policy used by the PPP profile.
    pub use_upnp: Option<String>,
    /// Local address or address-pool name assigned by the PPP profile.
    pub local_address: Option<String>,
    /// Remote address or address-pool name assigned by the PPP profile.
    pub remote_address: Option<String>,
}
