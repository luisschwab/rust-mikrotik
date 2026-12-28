// SPDX-License-Identifier: MIT OR Apache-2.0

//! MPLS label selectors returned by the `RouterOS` configuration API.

use alloc::string::String;
use alloc::string::ToString;
use core::fmt;
use core::net::Ipv4Addr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// Numeric label accepted by the `RouterOS` configuration API.
///
/// The API accepts and prints the inclusive upper endpoint 1048576, even though
/// packet labels have only 20 bits. This models configuration readback, without
/// asserting that the endpoint is a valid label in an MPLS packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterOsMplsLabelNumber(u32);
impl RouterOsMplsLabelNumber {
    /// Return the configured numeric value.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}
impl TryFrom<u32> for RouterOsMplsLabelNumber {
    type Error = ParseError;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value <= 1_048_576 {
            Ok(Self(value))
        } else {
            Err(ParseError::MplsValue)
        }
    }
}
impl FromStr for RouterOsMplsLabelNumber {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.parse::<u32>().map_err(|_| ParseError::MplsValue)?.try_into()
    }
}

/// Numeric label or a named label selector returned by MPLS mapping menus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MplsLabel {
    /// An explicitly configured numeric label.
    Number(RouterOsMplsLabelNumber),
    /// Router alert label.
    RouterAlert,
    /// Explicit null for IPv4.
    Ipv4ExplicitNull,
    /// Explicit null for IPv6.
    Ipv6ExplicitNull,
    /// Implicit null for penultimate hop popping.
    ImplicitNull,
    /// No label binding, distinct from an absent API property.
    None,
}
impl FromStr for MplsLabel {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "alert" => Ok(Self::RouterAlert),
            "expl-null" => Ok(Self::Ipv4ExplicitNull),
            "expl-null6" => Ok(Self::Ipv6ExplicitNull),
            "impl-null" => Ok(Self::ImplicitNull),
            "none" => Ok(Self::None),
            _ => value.parse().map(Self::Number),
        }
    }
}
impl fmt::Display for MplsLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(value) => value.0.fmt(f),
            Self::RouterAlert => f.write_str("alert"),
            Self::Ipv4ExplicitNull => f.write_str("expl-null"),
            Self::Ipv6ExplicitNull => f.write_str("expl-null6"),
            Self::ImplicitNull => f.write_str("impl-null"),
            Self::None => f.write_str("none"),
        }
    }
}
impl Serialize for MplsLabel {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for MplsLabel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Six-octet LDP identifier: IPv4 LSR ID and a 16-bit label space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MplsLdpIdentifier {
    /// Label switching router identifier.
    pub lsr_id: Ipv4Addr,
    /// Label space advertised by this router.
    pub label_space: u16,
}
impl FromStr for MplsLdpIdentifier {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (lsr_id, label_space) = value.split_once(':').ok_or(ParseError::MplsValue)?;
        Ok(Self {
            lsr_id: lsr_id.parse().map_err(|_| ParseError::MplsValue)?,
            label_space: label_space.parse().map_err(|_| ParseError::MplsValue)?,
        })
    }
}
impl fmt::Display for MplsLdpIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.lsr_id, self.label_space)
    }
}
impl Serialize for MplsLdpIdentifier {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for MplsLdpIdentifier {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
