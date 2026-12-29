// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded, ordered dBm ranges used by wireless policy rules.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::ParseError;

/// An inclusive wireless policy range with endpoints in -120..=120 dBm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WirelessSignalRange {
    /// Lower inclusive native dBm bound.
    minimum: i16,
    /// Upper inclusive native dBm bound.
    maximum: i16,
}

impl WirelessSignalRange {
    /// Return the minimum accepted signal strength in dBm.
    #[must_use]
    pub const fn minimum_dbm(self) -> i16 {
        self.minimum
    }

    /// Return the maximum accepted signal strength in dBm.
    #[must_use]
    pub const fn maximum_dbm(self) -> i16 {
        self.maximum
    }
}

impl FromStr for WirelessSignalRange {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (minimum, maximum) = value.split_once("..").ok_or(ParseError::WirelessSignalRange)?;
        let minimum = minimum.parse::<i16>().map_err(|_| ParseError::WirelessSignalRange)?;
        let maximum = maximum.parse::<i16>().map_err(|_| ParseError::WirelessSignalRange)?;
        if !(-120..=120).contains(&minimum) || !(-120..=120).contains(&maximum) || minimum > maximum {
            return Err(ParseError::WirelessSignalRange);
        }
        Ok(Self { minimum, maximum })
    }
}

impl fmt::Display for WirelessSignalRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}..{}", self.minimum, self.maximum)
    }
}

impl TryFrom<String> for WirelessSignalRange {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<WirelessSignalRange> for String {
    fn from(value: WirelessSignalRange) -> Self {
        value.to_string()
    }
}
