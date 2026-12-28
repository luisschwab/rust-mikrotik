// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/ipv6/dhcp-server` menu family.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv6Addr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::DhcpDuid;
use crate::primitives::DhcpLeaseStatus;
use crate::primitives::DhcpReconfigureStatus;
use crate::primitives::FirewallAddressListName;
use crate::primitives::SensitiveString;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ipv6/dhcp-server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6DhcpServer {
    /// Suffix for DNS entries created from leases.
    pub add_dns_entries_suffix: Option<String>,
    /// IPv6 firewall address lists receiving the leased prefix or address.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub address_lists: Vec<FirewallAddressListName>,
    /// Configured `DHCPv6` option names and option-set references.
    #[serde(deserialize_with = "crate::comma_list")]
    pub dhcp_option: Vec<String>,

    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Pool supplying addresses to clients.
    pub address_pool: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether this server is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Server DUID.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub duid: Option<DhcpDuid>,
    /// Whether `RouterOS` created this server dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether `IA_NA` bindings are ignored.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ignore_ia_na_bindings: Option<bool>,
    /// Interface serving `DHCPv6` requests.
    pub interface: Option<String>,
    /// Whether the configured server is currently invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Configured lease lifetime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lease_time: Option<RouterOsDuration>,
    /// Configured server name.
    pub name: Option<String>,
    /// Preference advertised to clients.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub preference: Option<u8>,
    /// Pool supplying delegated prefixes.
    pub prefix_pool: Option<String>,
    /// Whether rapid commit is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub rapid_commit: Option<bool>,
    /// Distance of routes installed for delegated prefixes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub route_distance: Option<u32>,
    /// Whether RADIUS supplies lease data.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_radius: Option<bool>,
    /// Whether lease reconfiguration is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_reconfigure: Option<bool>,
}

/// Response row from `/ipv6/dhcp-server/binding/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6DhcpServerBinding {
    /// Fully qualified domain name reported for the bound client.
    pub fqdn: Option<String>,
    /// IPv6 firewall address lists receiving the leased prefix or address.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub address_lists: Vec<FirewallAddressListName>,
    /// Configured `DHCPv6` option names and option-set references.
    #[serde(deserialize_with = "crate::comma_list")]
    pub dhcp_option: Vec<String>,

    /// Authentication material negotiated for server-initiated renewal.
    #[serde(skip_serializing)]
    pub reconfigure_key: Option<SensitiveString>,
    /// Number of authenticated reconfiguration messages sent.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reconfigure_last_sent: Option<u64>,
    /// Progress of the most recent authenticated reconfiguration attempt.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reconfigure_status: Option<DhcpReconfigureStatus>,
    /// Remaining valid lifetime of the active binding.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub expires_after: Option<RouterOsDuration>,
    /// Source pool of the delegated prefix.
    pub prefix_pool: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Server currently responsible for this binding.
    pub active_server: Option<String>,
    /// Assigned address or delegated prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpPrefix>,
    /// Client address observed by the server.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub client_address: Option<Ipv6Addr>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether this binding is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Client DUID.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub duid: Option<DhcpDuid>,
    /// Whether `RouterOS` learned this binding dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Identity association type.
    pub ia_type: Option<String>,
    /// Identity association ID.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub iaid: Option<u32>,
    /// Whether this binding is invalid in the current configuration.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Time elapsed since the client was last seen.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_seen: Option<RouterOsDuration>,
    /// Configured binding lifetime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub life_time: Option<RouterOsDuration>,
    /// Whether RADIUS supplied this binding.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub radius: Option<bool>,
    /// Configured server name.
    pub server: Option<String>,
    /// Current binding state.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<DhcpLeaseStatus>,
}

/// Response row from `/ipv6/dhcp-server/option/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6DhcpServerOption {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `DHCPv6` option code.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub code: Option<u16>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Configured option name.
    pub name: Option<String>,
    /// Encoded value returned by `RouterOS`.
    pub raw_value: Option<String>,
    /// Configured value expression.
    pub value: Option<String>,
}

/// Response row from `/ipv6/dhcp-server/option/sets/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6DhcpServerOptionSet {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// User-supplied comment, when supported by this release.
    pub comment: Option<String>,
    /// Configured option-set name.
    pub name: Option<String>,
    /// Member option names in the `RouterOS` wire format.
    pub options: Option<String>,
}
