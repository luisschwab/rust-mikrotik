// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ipv6/dhcp-client/print`, `/ipv6/dhcp-client/option/print`.

use alloc::string::String;
use core::net::Ipv6Addr;

use serde::Deserialize;
use serde::Deserializer;
use serde::Serialize;
use serde::de::Error as _;

use crate::RouterOsId;
use crate::primitives::DhcpClientStatus;
use crate::primitives::DhcpDelegatedPrefix;
use crate::primitives::DhcpDuid;
use crate::primitives::GatewayCheck;
use crate::primitives::SensitiveString;
use crate::primitives::ip::IpPrefix;

/// Response row from `/ipv6/dhcp-client/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6DhcpClient {
    /// Authentication material negotiated for server-initiated renewal.
    #[serde(skip_serializing)]
    pub reconfigure_key: Option<SensitiveString>,
    /// Number of authenticated reconfiguration messages received.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reconfigure_last_counter: Option<u64>,
    /// Delegated prefix and remaining lifetime returned by an active client.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix: Option<DhcpDelegatedPrefix>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Whether a delegated prefix may be accepted without an address.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub accept_prefix_without_address: Option<bool>,
    /// Whether a default route is installed from the lease.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_default_route: Option<bool>,
    /// Whether the server may reconfigure this client.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_reconfigure: Option<bool>,
    /// Gateway reachability check policy.
    pub check_gateway: Option<GatewayCheck>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Explicit client DUID in the `RouterOS` hex format.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub custom_duid: Option<DhcpDuid>,
    /// Explicit `IA_NA` identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub custom_iana_id: Option<u32>,
    /// Explicit `IA_PD` identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub custom_iapd_id: Option<u32>,
    /// Distance assigned to an accepted default route.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub default_route_distance: Option<u32>,
    /// Routing tables receiving a default route.
    pub default_route_tables: Option<String>,
    /// Client option names in the original `RouterOS` syntax.
    pub dhcp_options: Option<String>,
    /// `DHCPv6` server address reported for an active lease.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dhcp_server_v6: Option<Ipv6Addr>,
    /// Whether this client is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Client DUID reported by `RouterOS`.
    #[serde(deserialize_with = "optional_client_duid")]
    pub duid: Option<DhcpDuid>,
    /// Interface requesting a `DHCPv6` lease.
    pub interface: Option<String>,
    /// Whether this client is invalid in the current configuration.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Name of the pool populated by a delegated prefix.
    pub pool_name: Option<String>,
    /// Prefix length assigned from the pool.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub pool_prefix_length: Option<u8>,
    /// Prefix hint sent in lease requests.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub prefix_hint: Option<IpPrefix>,
    /// Firewall address lists receiving a delegated prefix.
    pub prefix_address_lists: Option<String>,
    /// Requested address and/or prefix resources.
    pub request: Option<String>,
    /// Whether the two-message rapid-commit exchange is requested.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub rapid_commit: Option<bool>,
    /// Script run when client lease state changes.
    #[serde(skip_serializing)]
    pub script: Option<SensitiveString>,
    /// Current client state.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub status: Option<DhcpClientStatus>,
    /// Whether DNS servers supplied by the peer are used.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_peer_dns: Option<bool>,
    /// Whether this interface's MAC address is used for the DUID.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_interface_duid: Option<bool>,
    /// Whether the server DUID is checked against the configured value.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub validate_server_duid: Option<bool>,
}

/// Disabled bridge clients without a MAC report `0x` before generating a DUID.
/// Keep the empty sentinel local to this runtime field; configured DUIDs remain strict.
fn optional_client_duid<'de, D>(deserializer: D) -> Result<Option<DhcpDuid>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)?
        .filter(|value| value != "0x")
        .map(|value| value.parse().map_err(D::Error::custom))
        .transpose()
}

/// Response row from `/ipv6/dhcp-client/option/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Ipv6DhcpClientOption {
    /// Whether this is a default option.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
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
