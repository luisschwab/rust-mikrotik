// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed hour/minute offsets used by manual clock configuration.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use super::ParseError;

/// A signed `RouterOS` hour/minute offset, with an optional leading plus sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UtcOffset(i16);

impl UtcOffset {
    /// Return the signed offset in seconds.
    #[must_use]
    pub const fn as_seconds(self) -> i32 {
        self.0 as i32 * 60
    }

    /// Whole minutes east of UTC.
    #[must_use]
    pub const fn minutes(self) -> i16 {
        self.0
    }

    /// The clock reports signed fields that can omit leading zeroes. Manual
    /// settings use fixed-width fields and permit offsets of a day or more.
    pub(super) fn clock(value: &str) -> Result<Self, ParseError> {
        if !value.starts_with(['+', '-']) {
            return Err(ParseError::RouterOsTimeZoneOffset);
        }
        Self::parse_parts(value, 23).ok_or(ParseError::RouterOsTimeZoneOffset)
    }

    /// Parses the signed or unsigned offset with the hour limit for the originating `RouterOS` field.
    fn parse_parts(value: &str, max_hours: u8) -> Option<Self> {
        let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
        let (hours, minutes) = unsigned.split_once(':')?;
        if !hours.bytes().chain(minutes.bytes()).all(|b| b.is_ascii_digit()) {
            return None;
        }
        let hours = hours.parse::<u8>().ok()?;
        let minutes = minutes.parse::<u8>().ok()?;
        if hours > max_hours || minutes >= 60 {
            return None;
        }
        let total = i16::from(hours) * 60 + i16::from(minutes);
        Some(Self(if value.starts_with('-') { -total } else { total }))
    }
}

impl FromStr for UtcOffset {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let unsigned = value.strip_prefix(['+', '-']).unwrap_or(value);
        if unsigned.len() != 5 || unsigned.as_bytes()[2] != b':' {
            return Err(ParseError::UtcOffset);
        }
        Self::parse_parts(value, 99).ok_or(ParseError::UtcOffset)
    }
}

impl fmt::Display for UtcOffset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { '-' } else { '+' };
        let absolute = self.0.abs();
        write!(formatter, "{sign}{:02}:{:02}", absolute / 60, absolute % 60)
    }
}

impl TryFrom<String> for UtcOffset {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<UtcOffset> for String {
    fn from(value: UtcOffset) -> Self {
        value.to_string()
    }
}
