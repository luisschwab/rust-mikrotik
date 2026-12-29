// SPDX-License-Identifier: MIT OR Apache-2.0

//! Release-aware endpoint resolution and named port annotations.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::net::IpAddr;
use core::net::SocketAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::primitives::IpEndpointAddress;
/// How a release renders IPv6 addresses in captured packet rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnifferIpv6EndpointFormat {
    /// IPv6 rows containing only the network address, including header-only captures.
    AddressOnly,
    /// TCP/UDP packet rows containing an inline transport port.
    InlinePort,
}

/// Validated capture endpoint, preserving optional service annotations.
///
/// An unbracketed IPv6 address ending in decimal digits can also represent an
/// address plus port. Both spellings are valid IP text, so decoding must not
/// silently choose one. Consumers resolve it using the release's IPv6 format
/// and choose address-only interpretation for protocols without ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SnifferEndpointAddress(String);
impl SnifferEndpointAddress {
    /// Return the validated wire value, including its service annotation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Resolve the endpoint using the explicitly selected IPv6 wire format.
    ///
    /// IPv4 and bracketed IPv6 sockets are unambiguous under either format.
    ///
    /// # Errors
    ///
    /// Returns a parse error if inline-port format is requested for an IPv6
    /// value whose suffix cannot represent a valid port.
    pub fn resolve(&self, format: SnifferIpv6EndpointFormat) -> Result<IpEndpointAddress, ParseError> {
        let value = without_service(&self.0)?;
        if value.parse::<SocketAddr>().is_ok() {
            return value.parse();
        }
        let address = value.parse::<IpAddr>().map_err(|_| ParseError::IpEndpointAddress)?;
        if address.is_ipv4() || format == SnifferIpv6EndpointFormat::AddressOnly {
            return value.parse();
        }
        let (address, port) = value.rsplit_once(':').ok_or(ParseError::IpEndpointAddress)?;
        let address = address.parse::<IpAddr>().map_err(|_| ParseError::IpEndpointAddress)?;
        let port = port.parse::<u16>().map_err(|_| ParseError::IpEndpointAddress)?;
        SocketAddr::new(address, port).to_string().parse()
    }
}
impl FromStr for SnifferEndpointAddress {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let base = without_service(value)?;
        if base.parse::<IpAddr>().is_err() && base.parse::<SocketAddr>().is_err() {
            return Err(ParseError::IpEndpointAddress);
        }
        Ok(Self(value.to_owned()))
    }
}
impl TryFrom<String> for SnifferEndpointAddress {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<SnifferEndpointAddress> for String {
    fn from(value: SnifferEndpointAddress) -> Self {
        value.0
    }
}
impl fmt::Display for SnifferEndpointAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Strip only a well-formed named-service annotation observed in capture rows.
fn without_service(value: &str) -> Result<&str, ParseError> {
    if let Some((base, service)) = value.rsplit_once(" (") {
        let service = service.strip_suffix(')').ok_or(ParseError::IpEndpointAddress)?;
        if service.is_empty()
            || !service
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(ParseError::IpEndpointAddress);
        }
        return Ok(base);
    }
    Ok(value)
}

/// Transport port rendered numerically with an optional named-service annotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SnifferProtocolPort {
    /// Numeric transport port.
    port: u16,
    /// Original validated rendering, including its optional service label.
    wire: String,
}
impl SnifferProtocolPort {
    /// Return the numeric transport port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}
impl FromStr for SnifferProtocolPort {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let port = without_service(value)?
            .parse::<u16>()
            .map_err(|_| ParseError::IpEndpointAddress)?;
        Ok(Self {
            port,
            wire: value.to_owned(),
        })
    }
}
impl TryFrom<String> for SnifferProtocolPort {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<SnifferProtocolPort> for String {
    fn from(value: SnifferProtocolPort) -> Self {
        value.wire
    }
}
impl fmt::Display for SnifferProtocolPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.wire)
    }
}
