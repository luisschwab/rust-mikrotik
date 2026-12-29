// SPDX-License-Identifier: MIT OR Apache-2.0

//! IP endpoints with an optional port.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// IP address with an optional transport port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct IpEndpointAddress(String);

impl IpEndpointAddress {
    /// Return the endpoint string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the IP address portion.
    #[must_use]
    pub fn address(&self) -> IpAddr {
        self.parts().0
    }

    /// Return the transport port, when present.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.parts().1
    }

    /// Split the validated value into parsed IP address and optional port.
    fn parts(&self) -> (IpAddr, Option<u16>) {
        parse_ip_endpoint_address(&self.0).expect("IpEndpointAddress stores only validated values")
    }
}

impl FromStr for IpEndpointAddress {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_ip_endpoint_address(value)?;

        Ok(Self(value.to_owned()))
    }
}

impl fmt::Display for IpEndpointAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IpEndpointAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Parse an IP endpoint value into address and optional port components.
fn parse_ip_endpoint_address(value: &str) -> Result<(IpAddr, Option<u16>), ParseError> {
    if let Ok(address) = value.parse::<IpAddr>() {
        return Ok((address, None));
    }

    let (address, port) = value.rsplit_once(':').ok_or(ParseError::IpEndpointAddress)?;
    let address = address
        .strip_prefix('[')
        .and_then(|address| address.strip_suffix(']'))
        .unwrap_or(address);
    let address = address.parse::<IpAddr>().map_err(|_| ParseError::IpEndpointAddress)?;
    let port = port.parse::<u16>().map_err(|_| ParseError::IpEndpointAddress)?;

    Ok((address, Some(port)))
}
