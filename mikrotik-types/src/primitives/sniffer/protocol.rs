// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capture directions, protocol labels, and traffic shares.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
/// Frame direction relative to the captured router interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnifferDirection {
    /// Received on the interface.
    #[serde(alias = "<-")]
    Rx,
    /// Transmitted on the interface.
    #[serde(alias = "->")]
    Tx,
    /// Preserve another release's direction label.
    #[serde(untagged)]
    Unknown(String),
}
impl FromStr for SnifferDirection {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "rx" | "<-" => Self::Rx,
            "tx" | "->" => Self::Tx,
            other => Self::Unknown(other.to_owned()),
        })
    }
}
impl fmt::Display for SnifferDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rx => "rx",
            Self::Tx => "tx",
            Self::Unknown(value) => value,
        })
    }
}

/// Network/transport protocol names rendered by the sniffer.
///
/// Only TCP and UDP imply inline transport ports; other labels retain their
/// names without interpreting a final IPv6 segment as a port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnifferIpProtocol {
    /// Transmission Control Protocol.
    Tcp,
    /// User Datagram Protocol.
    Udp,
    /// IPv4 Internet Control Message Protocol.
    Icmp,
    /// IPv6 Internet Control Message Protocol.
    #[serde(rename = "icmpv6")]
    Icmpv6,
    /// Preserve another protocol name or number.
    #[serde(untagged)]
    Unknown(String),
}
impl FromStr for SnifferIpProtocol {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "icmp" => Self::Icmp,
            "icmpv6" => Self::Icmpv6,
            other => Self::Unknown(other.to_owned()),
        })
    }
}
impl fmt::Display for SnifferIpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Icmpv6 => "icmpv6",
            Self::Unknown(value) => value,
        })
    }
}

/// Link-layer protocol rendered by packet and protocol-total rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SnifferMacProtocol {
    /// IPv4 `EtherType`.
    #[serde(rename = "ip")]
    Ipv4,
    /// IPv6 `EtherType`.
    Ipv6,
    /// Address Resolution Protocol `EtherType`.
    Arp,
    /// Preserve another protocol name or `EtherType` number.
    #[serde(untagged)]
    Unknown(String),
}
impl FromStr for SnifferMacProtocol {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "ip" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            "arp" => Self::Arp,
            other => Self::Unknown(other.to_owned()),
        })
    }
}
impl fmt::Display for SnifferMacProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ipv4 => "ip",
            Self::Ipv6 => "ipv6",
            Self::Arp => "arp",
            Self::Unknown(value) => value,
        })
    }
}

/// Share of captured traffic, expressed as a finite percentage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SnifferTrafficShare {
    /// Original decimal spelling avoids rounding public measurements.
    wire: String,
    /// Validated percentage for numerical consumers.
    percent: f64,
}
impl SnifferTrafficShare {
    /// Convert the integer hundredths of a percent returned by the protocol getter.
    ///
    /// # Errors
    ///
    /// Returns an error if the getter reports more than 100 percent.
    pub fn from_basis_points(value: u16) -> Result<Self, ParseError> {
        if value > 10000 {
            return Err(ParseError::SnifferTrafficShare);
        }
        format!("{}.{:02}", value / 100, value % 100).parse()
    }

    /// Return the percentage of captured traffic.
    #[must_use]
    pub const fn as_percent(&self) -> f64 {
        self.percent
    }
}
impl FromStr for SnifferTrafficShare {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let number = value.parse::<f64>().map_err(|_| ParseError::SnifferTrafficShare)?;
        if !number.is_finite() || !(0.0..=100.0).contains(&number) {
            return Err(ParseError::SnifferTrafficShare);
        }
        Ok(Self {
            wire: value.to_owned(),
            percent: number,
        })
    }
}
impl TryFrom<String> for SnifferTrafficShare {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<SnifferTrafficShare> for String {
    fn from(value: SnifferTrafficShare) -> Self {
        value.wire
    }
}
impl fmt::Display for SnifferTrafficShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.wire)
    }
}
