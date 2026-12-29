// SPDX-License-Identifier: MIT OR Apache-2.0

//! Hardware addresses and interface-specific MAC values.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// MAC-48 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddress([u8; 6]);

impl MacAddress {
    /// Return the six MAC address octets.
    #[must_use]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl FromStr for MacAddress {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut octets = [0; 6];
        let mut parts = value.split(':');

        for octet in &mut octets {
            let part = parts.next().ok_or(ParseError::MacAddress)?;
            if part.len() != 2 {
                return Err(ParseError::MacAddress);
            }
            *octet = u8::from_str_radix(part, 16).map_err(|_| ParseError::MacAddress)?;
        }

        if parts.next().is_some() {
            return Err(ParseError::MacAddress);
        }

        Ok(Self(octets))
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl Serialize for MacAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for MacAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// MAC address reported by `/interface/print`, including `RouterOS`'s sentinel
/// for interfaces that do not yet have a valid address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterfaceMacAddress {
    /// A valid hardware address.
    Valid(MacAddress),
    /// `RouterOS` reported `(invalid)` for an uninitialized virtual interface.
    Invalid,
}

impl InterfaceMacAddress {
    /// Return the hardware address when `RouterOS` has assigned one.
    #[must_use]
    pub const fn valid(self) -> Option<MacAddress> {
        match self {
            Self::Valid(address) => Some(address),
            Self::Invalid => None,
        }
    }
}

impl FromStr for InterfaceMacAddress {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "(invalid)" {
            Ok(Self::Invalid)
        } else {
            value.parse().map(Self::Valid)
        }
    }
}

impl fmt::Display for InterfaceMacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Valid(address) => address.fmt(f),
            Self::Invalid => f.write_str("(invalid)"),
        }
    }
}

impl Serialize for InterfaceMacAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for InterfaceMacAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
