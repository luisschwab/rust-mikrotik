// SPDX-License-Identifier: MIT OR Apache-2.0

//! IP prefixes and host-or-prefix selectors.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// IP prefix in `RouterOS` slash notation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct IpPrefix(String);

impl IpPrefix {
    /// Return the prefix string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the IP address portion.
    ///
    /// # Panics
    ///
    /// Panics if the stored value is not a valid IP prefix. Values are validated
    /// when constructing or deserializing `IpPrefix`.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        let address = self.0.split_once('/').map_or(self.0.as_str(), |(address, _)| address);
        address
            .split_once('%')
            .map_or(address, |(address, _)| address)
            .parse()
            .expect("IpPrefix stores only validated IP addresses")
    }

    /// Return the validated network prefix length.
    ///
    /// # Panics
    ///
    /// Panics if the stored value is not a valid IP prefix. Values are validated
    /// when constructing or deserializing `IpPrefix`.
    #[must_use]
    pub fn prefix_length(&self) -> u8 {
        self.0
            .rsplit_once('/')
            .and_then(|(_, prefix)| prefix.parse().ok())
            .expect("IpPrefix stores only validated prefix lengths")
    }

    /// Return whether this prefix identifies exactly one host address.
    #[must_use]
    pub fn is_host(&self) -> bool {
        self.prefix_length() == if self.address().is_ipv4() { 32 } else { 128 }
    }
}

impl FromStr for IpPrefix {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value.split_once('/').ok_or(ParseError::IpPrefix)?;
        let prefix = prefix.parse::<u8>().map_err(|_| ParseError::IpPrefix)?;
        let address = address
            .split_once('%')
            .map_or(address, |(address, _)| address)
            .parse::<IpAddr>()
            .map_err(|_| ParseError::IpPrefix)?;

        let max_prefix = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };

        if prefix <= max_prefix {
            Ok(Self(value.to_owned()))
        } else {
            Err(ParseError::IpPrefix)
        }
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IpPrefix {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// An IP host or explicitly prefixed network, preserving the wire distinction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum IpHostOrPrefix {
    /// A single IPv4 or IPv6 host.
    Host(IpAddr),
    /// An IPv4 or IPv6 network with its explicit prefix length.
    Prefix(IpPrefix),
}
impl FromStr for IpHostOrPrefix {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.contains('/') {
            value.parse().map(Self::Prefix)
        } else {
            value.parse().map(Self::Host).map_err(|_| ParseError::IpPrefix)
        }
    }
}
impl fmt::Display for IpHostOrPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(value) => value.fmt(f),
            Self::Prefix(value) => value.fmt(f),
        }
    }
}
impl<'de> Deserialize<'de> for IpHostOrPrefix {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
