// SPDX-License-Identifier: MIT OR Apache-2.0

//! Addresses qualified by a network interface.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// IP address with an optional `RouterOS` interface scope, for example `192.168.1.31%ether1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ScopedIpAddress(String);

impl ScopedIpAddress {
    /// Return the scoped address string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the IP address portion.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        let (address, _) = self.parts();
        address
    }

    /// Return the scope interface, when present.
    #[must_use]
    pub fn scope(&self) -> Option<&str> {
        self.0.split_once('%').map(|(_, scope)| scope)
    }

    /// Split the validated value into parsed IP address and optional scope.
    fn parts(&self) -> (IpAddr, Option<&str>) {
        let (address, scope) = self
            .0
            .split_once('%')
            .map_or((self.0.as_str(), None), |(address, scope)| (address, Some(scope)));

        (
            address
                .parse()
                .expect("ScopedIpAddress stores only validated IP addresses"),
            scope,
        )
    }
}

impl FromStr for ScopedIpAddress {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, scope) = value
            .split_once('%')
            .map_or((value, None), |(address, scope)| (address, Some(scope)));

        address.parse::<IpAddr>().map_err(|_| ParseError::ScopedIpAddress)?;

        if scope.is_some_and(str::is_empty) {
            return Err(ParseError::ScopedIpAddress);
        }

        Ok(Self(value.to_owned()))
    }
}

impl fmt::Display for ScopedIpAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ScopedIpAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
