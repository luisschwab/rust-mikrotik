// SPDX-License-Identifier: MIT OR Apache-2.0

//! IP hosts, prefixes, and inclusive address ranges returned by access policies.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use super::IpHostOrPrefix;
use crate::ParseError;

/// Validated inclusive range within a single IP address family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAddressInterval {
    /// Inclusive lower bound, validated against the upper bound.
    start: IpAddr,
    /// Inclusive upper bound in the same address family.
    end: IpAddr,
}
impl IpAddressInterval {
    /// First included host.
    #[must_use]
    pub const fn start(&self) -> IpAddr {
        self.start
    }
    /// Last included host.
    #[must_use]
    pub const fn end(&self) -> IpAddr {
        self.end
    }
}
impl FromStr for IpAddressInterval {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (start, end) = value.split_once('-').ok_or(ParseError::IpAddressSelection)?;
        let start: IpAddr = start.parse().map_err(|_| ParseError::IpAddressSelection)?;
        let end: IpAddr = end.parse().map_err(|_| ParseError::IpAddressSelection)?;
        if start.is_ipv4() != end.is_ipv4() || start > end {
            return Err(ParseError::IpAddressSelection);
        }
        Ok(Self { start, end })
    }
}
impl fmt::Display for IpAddressInterval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.start, self.end)
    }
}

/// Host, explicitly prefixed network, or inclusive range used in an access policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpAddressSelection {
    /// A single host or explicit IPv4/IPv6 network.
    HostOrPrefix(IpHostOrPrefix),
    /// Inclusive interval of hosts.
    Range(IpAddressInterval),
}
impl FromStr for IpAddressSelection {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.contains('-') {
            value.parse().map(Self::Range)
        } else {
            value
                .parse()
                .map(Self::HostOrPrefix)
                .map_err(|_| ParseError::IpAddressSelection)
        }
    }
}
impl fmt::Display for IpAddressSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostOrPrefix(value) => value.fmt(f),
            Self::Range(value) => value.fmt(f),
        }
    }
}
impl Serialize for IpAddressSelection {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for IpAddressSelection {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
