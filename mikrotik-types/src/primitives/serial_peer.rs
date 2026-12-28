// SPDX-License-Identifier: MIT OR Apache-2.0

//! Expanded serial forwarding peer syntax introduced in `RouterOS` v7.23.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use super::IpAddressSelection;
use crate::ParseError;

/// Remote address selection with an optional transport port (`address@port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerialRemotePeer {
    /// Validated remote address selection.
    addresses: IpAddressSelection,
    /// Explicit peer port selected by the optional `@` suffix.
    port: Option<u16>,
}
impl SerialRemotePeer {
    /// Host, network, or range selected by this peer specification.
    #[must_use]
    pub const fn addresses(&self) -> &IpAddressSelection {
        &self.addresses
    }
    /// Explicit transport port, if configured.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }
}
impl FromStr for SerialRemotePeer {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (addresses, port) = match value.split_once('@') {
            Some((addresses, port)) => (
                addresses,
                Some(port.parse::<u16>().map_err(|_| ParseError::SerialRemotePeer)?),
            ),
            None => (value, None),
        };
        let addresses = addresses.parse().map_err(|_| ParseError::SerialRemotePeer)?;
        Ok(Self { addresses, port })
    }
}
impl fmt::Display for SerialRemotePeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.addresses.fmt(f)?;
        if let Some(port) = self.port {
            write!(f, "@{port}")?;
        }
        Ok(())
    }
}
impl Serialize for SerialRemotePeer {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for SerialRemotePeer {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
