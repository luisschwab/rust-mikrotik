// SPDX-License-Identifier: MIT OR Apache-2.0

//! Fixed-position LACP state flags from bonding monitors.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use super::ParseError;

/// Eight LACP state positions: activity, timeout, aggregation, synchronization,
/// collecting, distributing, defaulted, and expired. A dash clears that position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct LacpPortFlags(String);

impl LacpPortFlags {
    /// Return the validated fixed-position wire representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for LacpPortFlags {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let positions = b"ATGSCDFE";
        if value.len() != positions.len()
            || !value
                .bytes()
                .zip(positions)
                .all(|(actual, expected)| actual == b'-' || actual == *expected)
        {
            return Err(ParseError::LacpPortFlags);
        }
        Ok(Self(value.into()))
    }
}

impl fmt::Display for LacpPortFlags {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LacpPortFlags {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
