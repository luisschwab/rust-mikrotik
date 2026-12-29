// SPDX-License-Identifier: MIT OR Apache-2.0

//! MAC address and port selectors in packet templates.

use alloc::string::String;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::MacAddress;
use crate::primitives::ParseError;

/// A packet-template MAC address with an optional bit mask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct TrafficTemplateMacAddress {
    /// Original MAC/mask rendering.
    wire: String,
    /// Validated Ethernet address.
    #[serde(skip)]
    address: MacAddress,
    /// Optional bit mask, allowing noncontiguous bits.
    #[serde(skip)]
    mask: Option<MacAddress>,
}
impl TrafficTemplateMacAddress {
    /// Return the selected Ethernet address.
    #[must_use]
    pub const fn address(&self) -> MacAddress {
        self.address
    }
    /// Return the explicitly supplied bit mask.
    #[must_use]
    pub const fn mask(&self) -> Option<MacAddress> {
        self.mask
    }
}
impl FromStr for TrafficTemplateMacAddress {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, mask) = value
            .split_once('/')
            .map_or((value, None), |(address, mask)| (address, Some(mask)));
        Ok(Self {
            wire: value.into(),
            address: address.parse()?,
            mask: mask.map(str::parse).transpose()?,
        })
    }
}
impl<'de> Deserialize<'de> for TrafficTemplateMacAddress {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A TCP/UDP port or inclusive transport port range in a generated header.
///
/// CHR rejects slash-separated UDP masks and uses decimal `start-end` ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct TrafficTemplatePort {
    /// Original port/range rendering.
    wire: String,
    /// First selected transport port.
    #[serde(skip)]
    port: u16,
    /// Last selected transport port, including a singleton's first port.
    #[serde(skip)]
    end_port: u16,
}
impl TrafficTemplatePort {
    /// Return the first selected port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
    /// Return the inclusive last selected port.
    #[must_use]
    pub const fn end_port(&self) -> u16 {
        self.end_port
    }
}
impl FromStr for TrafficTemplatePort {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || ParseError::TrafficTemplatePort;
        let (start, end) = value.split_once('-').unwrap_or((value, value));
        let parse = |port: &str| {
            if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid());
            }
            port.parse::<u16>().map_err(|_| invalid())
        };
        let port = parse(start)?;
        let end_port = parse(end)?;
        if port > end_port {
            return Err(invalid());
        }
        Ok(Self {
            wire: value.into(),
            port,
            end_port,
        })
    }
}
impl<'de> Deserialize<'de> for TrafficTemplatePort {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
