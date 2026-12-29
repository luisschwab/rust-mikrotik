// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validated MPLS traffic-engineering configuration values.

use alloc::string::String;
use alloc::string::ToString;
use core::fmt;
use core::net::IpAddr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// Finite nonnegative flood-control coefficient, preserving its wire spelling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct MplsFloodFactor(String);
impl FromStr for MplsFloodFactor {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let number = value.parse::<f64>().map_err(|_| ParseError::MplsValue)?;
        if number.is_finite() && number >= 0.0 {
            Ok(Self(value.into()))
        } else {
            Err(ParseError::MplsValue)
        }
    }
}
impl fmt::Display for MplsFloodFactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for MplsFloodFactor {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Flood threshold expressed as an integral percentage from zero through 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct MplsFloodThreshold(u8);
impl FromStr for MplsFloodThreshold {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let number = value.parse::<u8>().map_err(|_| ParseError::MplsValue)?;
        if number <= 100 {
            Ok(Self(number))
        } else {
            Err(ParseError::MplsValue)
        }
    }
}
impl fmt::Display for MplsFloodThreshold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl<'de> Deserialize<'de> for MplsFloodThreshold {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        if value <= 100 {
            Ok(Self(value))
        } else {
            Err(serde::de::Error::custom("MPLS flood threshold exceeds 100"))
        }
    }
}

/// Automatic or explicitly configured MPLS tunnel ingress address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MplsTunnelSource {
    /// Select the ingress address automatically.
    Auto,
    /// Use an explicitly selected address.
    Address(IpAddr),
}
impl FromStr for MplsTunnelSource {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "auto" {
            Ok(Self::Auto)
        } else {
            value.parse().map(Self::Address).map_err(|_| ParseError::MplsValue)
        }
    }
}
impl fmt::Display for MplsTunnelSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Address(value) => value.fmt(f),
        }
    }
}
impl<'de> Deserialize<'de> for MplsTunnelSource {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for MplsTunnelSource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

/// Explicit traffic-engineering hop selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MplsHopKind {
    /// The next hop must be directly adjacent.
    Strict,
    /// Intermediate hops may be selected by routing.
    Loose,
}

/// An explicit path hop, retaining the address and adjacency requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MplsPathHop {
    /// Address identifying the selected hop.
    pub address: IpAddr,
    /// Whether intermediate hops are allowed.
    pub kind: MplsHopKind,
    /// Delimiter observed on this release: v6 colon or v7 slash.
    separator: char,
}
impl FromStr for MplsPathHop {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, kind, separator) = if let Some((address, kind)) = value.rsplit_once('/') {
            (address, kind, '/')
        } else {
            let (address, kind) = value.rsplit_once(':').ok_or(ParseError::MplsValue)?;
            (address, kind, ':')
        };
        let kind = match kind {
            "strict" => MplsHopKind::Strict,
            "loose" => MplsHopKind::Loose,
            _ => return Err(ParseError::MplsValue),
        };
        Ok(Self {
            address: address.parse().map_err(|_| ParseError::MplsValue)?,
            kind,
            separator,
        })
    }
}
impl fmt::Display for MplsPathHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}{}",
            self.address,
            self.separator,
            match self.kind {
                MplsHopKind::Strict => "strict",
                MplsHopKind::Loose => "loose",
            }
        )
    }
}
impl Serialize for MplsPathHop {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}
impl<'de> Deserialize<'de> for MplsPathHop {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
