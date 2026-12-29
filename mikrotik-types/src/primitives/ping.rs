// SPDX-License-Identifier: MIT OR Apache-2.0

//! Address families returned by successful IP, MAC, and ARP pings.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::primitives::MacAddress;

/// The responding host, which is a MAC address for both MAC and ARP ping.
///
/// The wire and serialized representation stays an address string. Successful
/// IP probes retain their IP address family rather than becoming arbitrary text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum PingHost {
    /// An IPv4 or IPv6 echo responder.
    Ip(IpAddr),
    /// A layer-2 responder to a MAC or ARP probe.
    Mac(MacAddress),
}
impl FromStr for PingHost {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        if let Ok(address) = wire.parse::<IpAddr>() {
            Ok(Self::Ip(address))
        } else {
            wire.parse::<MacAddress>()
                .map(Self::Mac)
                .map_err(|_| ParseError::PingHost)
        }
    }
}
impl fmt::Display for PingHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(address) => write!(f, "{address}"),
            Self::Mac(address) => write!(f, "{address}"),
        }
    }
}
impl TryFrom<String> for PingHost {
    type Error = ParseError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<PingHost> for String {
    fn from(value: PingHost) -> Self {
        value.to_string()
    }
}
impl From<IpAddr> for PingHost {
    fn from(address: IpAddr) -> Self {
        Self::Ip(address)
    }
}
impl From<MacAddress> for PingHost {
    fn from(address: MacAddress) -> Self {
        Self::Mac(address)
    }
}
