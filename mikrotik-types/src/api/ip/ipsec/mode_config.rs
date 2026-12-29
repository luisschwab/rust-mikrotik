// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/mode-config/print`.

use alloc::string::String;
use alloc::string::ToString as _;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;

/// Response row from `/ip/ipsec/mode-config/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecModeConfig {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Mode configuration name.
    pub name: Option<String>,
    /// Whether this is the built-in row.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// Whether the peer acts as a mode-config responder.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub responder: Option<bool>,
    /// How DNS servers supplied by the responder are used.
    pub use_responder_dns: Option<ResponderDnsMode>,
    /// Whether the responder supplies the router's configured DNS servers.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub system_dns: Option<bool>,
    /// Address assigned directly, or the `none` sentinel.
    pub address: Option<IpsecModeAddress>,
    /// Prefix length of the assigned address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address_prefix_length: Option<u8>,
    /// Address pool used to allocate an address to the peer.
    pub address_pool: Option<String>,
    /// Connection mark used to select an initiator configuration.
    pub connection_mark: Option<String>,
    /// DNS suffixes supplied to a peer.
    #[serde(deserialize_with = "crate::comma_list")]
    pub split_dns: Vec<String>,
    /// Subnets sent to a peer for split tunneling.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub split_include: Vec<IpPrefix>,
    /// Source address list used by an initiator.
    pub src_address_list: Option<String>,
    /// Explicit DNS servers supplied to a peer.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub static_dns: Vec<IpAddr>,
}

/// Direct mode-config address, including the `RouterOS` `none` sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum IpsecModeAddress {
    /// No direct address is assigned.
    None,
    /// A single IP address is assigned.
    Address(IpAddr),
}

impl TryFrom<String> for IpsecModeAddress {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value == "none" {
            Ok(Self::None)
        } else {
            value
                .parse()
                .map(Self::Address)
                .map_err(|_| String::from("invalid IPsec mode-config address"))
        }
    }
}

impl From<IpsecModeAddress> for String {
    fn from(value: IpsecModeAddress) -> Self {
        match value {
            IpsecModeAddress::None => Self::from("none"),
            IpsecModeAddress::Address(address) => address.to_string(),
        }
    }
}

/// DNS policy accepted by `RouterOS` `IPsec` mode configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponderDnsMode {
    /// Do not use responder DNS servers.
    No,
    /// Use responder DNS servers.
    Yes,
    /// Use only responder DNS servers.
    Exclusively,
}
