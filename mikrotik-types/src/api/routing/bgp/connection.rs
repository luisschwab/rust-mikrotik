// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bgp/connection/print`.

use alloc::string::String;
use alloc::string::ToString as _;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::BgpRole;
use crate::primitives::FirewallAddressListName;
use crate::primitives::ParseError;
use crate::primitives::ip::IpPrefix;
use crate::primitives::routing::RoutingTableName;
use crate::primitives::system::RouterOsDuration;

/// BGP remote address as reported by `RouterOS`.
///
/// `RouterOS` may report BGP connection remote addresses either as a bare IP or
/// as a host prefix such as `192.0.2.1/32`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BgpRemoteAddress(String);

impl BgpRemoteAddress {
    /// Return the stored `RouterOS` value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the IP address portion.
    ///
    /// # Panics
    ///
    /// Panics if the stored value is not a valid IP address or IP prefix. Values
    /// are validated when constructing or deserializing `BgpRemoteAddress`.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        self.0
            .split_once('/')
            .map_or(self.0.as_str(), |(address, _)| address)
            .parse()
            .expect("BgpRemoteAddress stores only validated IP addresses")
    }
}

impl FromStr for BgpRemoteAddress {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.parse::<IpAddr>().is_ok() || value.parse::<IpPrefix>().is_ok() {
            Ok(Self(value.to_string()))
        } else {
            Err(ParseError::IpEndpointAddress)
        }
    }
}

impl fmt::Display for BgpRemoteAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BgpRemoteAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Response row from `/routing/bgp/connection/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpConnection {
    /// Retain sent prefix attributes for saved-advertisement diagnostics.
    #[serde(rename = "output.keep-sent-attributes", deserialize_with = "crate::optional_bool")]
    pub output_keep_sent_attributes: Option<bool>,
    /// Comment configured on the BGP connection.
    pub comment: Option<String>,
    /// Configured hold interval, including inherited template values.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hold_time: Option<RouterOsDuration>,
    /// Configured keepalive interval, including inherited template values.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub keepalive_time: Option<RouterOsDuration>,
    /// Incoming route filter chain.
    #[serde(rename = "input.filter")]
    pub input_filter: Option<String>,
    /// Address list used to originate networks.
    #[serde(rename = "output.network", deserialize_with = "crate::optional_from_str")]
    pub output_network: Option<FirewallAddressListName>,

    /// Diagnostic explaining the current row state.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Cisco vpls nlri len fmt reported by `RouterOS`.
    pub cisco_vpls_nlri_len_fmt: Option<String>,
    /// Listen reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub listen: Option<bool>,
    /// Local address reported by `RouterOS`.
    #[serde(rename = "local.address", deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Multihop reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub multihop: Option<bool>,
    /// Remote port reported by `RouterOS`.
    #[serde(rename = "remote.port", deserialize_with = "crate::optional_from_str")]
    pub remote_port: Option<u16>,
    /// Templates reported by `RouterOS`.
    #[serde(deserialize_with = "crate::comma_list")]
    pub templates: Vec<String>,
    /// Use bfd reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_bfd: Option<bool>,

    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Connection name.
    pub name: Option<String>,
    /// Remote peer address.
    #[serde(alias = "remote.address")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_address: Option<BgpRemoteAddress>,
    /// Remote autonomous system number.
    #[serde(alias = "remote.as")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_as: Option<u32>,
    /// Whether this connection is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Local autonomous system number.
    #[serde(rename = "as", deserialize_with = "crate::optional_from_str")]
    pub autonomous_system: Option<u32>,
    /// Whether this connection represents a connected session.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub connect: Option<bool>,
    /// Whether this connection is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// BGP instance associated with the connection.
    pub instance: Option<String>,
    /// Default local source address.
    #[serde(rename = "local.default-address", deserialize_with = "crate::optional_from_str")]
    pub local_default_address: Option<IpAddr>,
    /// Local BGP role.
    #[serde(rename = "local.role")]
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_role: Option<BgpRole>,
    /// Routing table used by the BGP connection.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub routing_table: Option<RoutingTableName>,
}
