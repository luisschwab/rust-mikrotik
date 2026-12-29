// SPDX-License-Identifier: MIT OR Apache-2.0

//! SOCKS endpoints can retain a transport port when `RouterOS` omits the source IP.

use alloc::string::String;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::primitives::IpEndpointAddress;

/// A validated SOCKS address, including the captured v7 `:port` source form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SocksEndpointAddress(String);

impl SocksEndpointAddress {
    /// Return the exact wire spelling, including an omitted source address.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the IP when present; do not replace an omitted IP with an unspecified one.
    #[must_use]
    pub fn address(&self) -> Option<IpAddr> {
        self.0
            .parse::<IpEndpointAddress>()
            .ok()
            .map(|endpoint| endpoint.address())
    }

    /// Return the optional transport port independently of source IP presence.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        match self.0.parse::<IpEndpointAddress>() {
            Ok(endpoint) => endpoint.port(),
            Err(_) => self.0.strip_prefix(':').and_then(|port| port.parse().ok()),
        }
    }
}

impl FromStr for SocksEndpointAddress {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.parse::<IpEndpointAddress>().is_ok()
            || value.strip_prefix(':').is_some_and(|port| port.parse::<u16>().is_ok())
        {
            Ok(Self(value.into()))
        } else {
            Err(ParseError::SocksEndpointAddress)
        }
    }
}

impl fmt::Display for SocksEndpointAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SocksEndpointAddress {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Connection directions documented by `MikroTik`'s SOCKS active connection table.
/// See <https://help.mikrotik.com/docs/spaces/ROS/pages/73826308/SOCKS>.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocksConnectionType {
    /// Incoming connection.
    In,
    /// Outgoing connection.
    Out,
    /// Newly initiated connection whose direction is not established yet.
    Unknown,
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn missing_source_ip_does_not_drop_its_port_or_invent_an_address() {
        let partial = ":61778".parse::<SocksEndpointAddress>().unwrap();
        assert_eq!(partial.address(), None);
        assert_eq!(partial.port(), Some(61778));
        assert_eq!(partial.to_string(), ":61778");
        let full = "10.64.1.2:61789".parse::<SocksEndpointAddress>().unwrap();
        assert_eq!(full.address(), Some("10.64.1.2".parse().unwrap()));
        assert_eq!(full.port(), Some(61789));
        for invalid in ["", ":", ":65536", ":-1", ":port", "999.0.0.1:80"] {
            assert!(invalid.parse::<SocksEndpointAddress>().is_err());
        }
        for wire in [":61778", "10.64.1.2:61789", "[2001:db8::1]:80", "::1"] {
            let value = wire.parse::<SocksEndpointAddress>().unwrap();
            assert_eq!(
                serde_json::from_str::<SocksEndpointAddress>(&serde_json::to_string(&value).unwrap()).unwrap(),
                value
            );
        }
    }
}
