// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random ranges in traffic generator packet templates.

use alloc::string::String;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::ParseError;

/// A generated header range printed as `byte-offset:bit-width:minimum-maximum`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct TrafficTemplateRandomRange {
    /// Original wire rendering.
    wire: String,
    /// Parsed byte offset.
    #[serde(skip)]
    offset: u32,
    /// Parsed bit width.
    #[serde(skip)]
    bits: u16,
    /// Parsed lower bound.
    #[serde(skip)]
    minimum: u128,
    /// Parsed upper bound.
    #[serde(skip)]
    maximum: u128,
}
impl TrafficTemplateRandomRange {
    /// Return the header byte offset.
    #[must_use]
    pub const fn offset(&self) -> u32 {
        self.offset
    }
    /// Return the randomized field width in bits.
    #[must_use]
    pub const fn bits(&self) -> u16 {
        self.bits
    }
    /// Return the inclusive minimum generated value.
    #[must_use]
    pub const fn minimum(&self) -> u128 {
        self.minimum
    }
    /// Return the inclusive maximum generated value.
    #[must_use]
    pub const fn maximum(&self) -> u128 {
        self.maximum
    }
}
impl FromStr for TrafficTemplateRandomRange {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let invalid = || ParseError::TrafficTemplateRandomRange;
        let (offset, rest) = value.split_once(':').ok_or_else(invalid)?;
        let (bits, range) = rest.split_once(':').ok_or_else(invalid)?;
        let (minimum, maximum) = range.split_once('-').ok_or_else(invalid)?;
        if [offset, bits, minimum, maximum]
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(invalid());
        }
        let offset = offset.parse().map_err(|_| invalid())?;
        let bits: u16 = bits.parse().map_err(|_| invalid())?;
        let minimum: u128 = minimum.parse().map_err(|_| invalid())?;
        let maximum: u128 = maximum.parse().map_err(|_| invalid())?;
        if bits == 0 || bits > 128 || minimum > maximum || (bits < 128 && maximum >= (1_u128 << bits)) {
            return Err(invalid());
        }
        Ok(Self {
            wire: value.into(),
            offset,
            bits,
            minimum,
            maximum,
        })
    }
}
impl<'de> Deserialize<'de> for TrafficTemplateRandomRange {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
