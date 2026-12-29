// SPDX-License-Identifier: MIT OR Apache-2.0

//! Security-association identifiers, negotiation states, and lifetime pairs.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use super::RouterOsDuration;
use crate::ParseError;

/// Validate a hexadecimal identifier without losing its native case or padding.
fn hexadecimal(value: &str, digits: usize) -> Result<u64, ParseError> {
    let hex = value.strip_prefix("0x").unwrap_or(value);
    if hex.is_empty() || hex.len() > digits || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ParseError::IpsecRuntime);
    }
    u64::from_str_radix(hex, 16).map_err(|_| ParseError::IpsecRuntime)
}

/// 32-bit security parameter index, preserving native hexadecimal spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpsecSpi {
    /// Original hexadecimal wire spelling.
    wire: String,
    /// Parsed security parameter index.
    value: u32,
}
impl IpsecSpi {
    /// Return the SPI as a number.
    #[must_use]
    pub const fn as_u32(&self) -> u32 {
        self.value
    }
}
impl FromStr for IpsecSpi {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let number = u32::try_from(hexadecimal(value, 8)?).map_err(|_| ParseError::IpsecRuntime)?;
        Ok(Self {
            wire: value.into(),
            value: number,
        })
    }
}
impl fmt::Display for IpsecSpi {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.wire)
    }
}
impl Serialize for IpsecSpi {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.wire)
    }
}
impl<'de> Deserialize<'de> for IpsecSpi {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// 64-bit IKE initiator or responder SPI, distinct from an ESP/AH SPI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IkeSpi {
    /// Original hexadecimal wire spelling.
    wire: String,
    /// Parsed IKE identifier.
    value: u64,
}
impl IkeSpi {
    /// Return the 64-bit IKE SPI as a number.
    #[must_use]
    pub const fn as_u64(&self) -> u64 {
        self.value
    }
}
impl FromStr for IkeSpi {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self {
            wire: value.into(),
            value: hexadecimal(value, 16)?,
        })
    }
}
impl fmt::Display for IkeSpi {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.wire)
    }
}
impl Serialize for IkeSpi {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.wire)
    }
}
impl<'de> Deserialize<'de> for IkeSpi {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Open negotiation-state vocabulary; intermediate states are preserved for callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct IpsecPeerState(String);
impl IpsecPeerState {
    /// Return whether phase one has established.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.0 == "established"
    }
    /// Return the native negotiation state.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl FromStr for IpsecPeerState {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty() {
            return Err(ParseError::IpsecRuntime);
        }
        Ok(Self(value.into()))
    }
}
impl<'de> Deserialize<'de> for IpsecPeerState {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Soft rekey and hard expiry lifetimes, separated by a slash on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpsecSaLifetime {
    /// Lifetime before soft rekey.
    soft: RouterOsDuration,
    /// Lifetime before hard expiry.
    hard: RouterOsDuration,
}
impl IpsecSaLifetime {
    /// Return the soft rekey lifetime.
    #[must_use]
    pub const fn soft(self) -> RouterOsDuration {
        self.soft
    }
    /// Return the hard expiry lifetime.
    #[must_use]
    pub const fn hard(self) -> RouterOsDuration {
        self.hard
    }
}
impl FromStr for IpsecSaLifetime {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (soft, hard) = value.split_once('/').ok_or(ParseError::IpsecRuntime)?;
        Ok(Self {
            soft: soft.parse().map_err(|_| ParseError::IpsecRuntime)?,
            hard: hard.parse().map_err(|_| ParseError::IpsecRuntime)?,
        })
    }
}
impl fmt::Display for IpsecSaLifetime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.soft, self.hard)
    }
}
impl Serialize for IpsecSaLifetime {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for IpsecSaLifetime {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
