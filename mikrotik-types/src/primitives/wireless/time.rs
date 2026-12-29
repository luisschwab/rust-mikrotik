// SPDX-License-Identifier: MIT OR Apache-2.0

//! Time-of-day and weekday restrictions for legacy access rules.

use alloc::string::String;
use alloc::string::ToString as _;
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::ParseError;
use crate::primitives::RouterOsDuration;

/// A weekday in the native wireless time-selection grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WirelessWeekday {
    /// Sunday.
    Sun,
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
}

impl FromStr for WirelessWeekday {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sun" => Ok(Self::Sun),
            "mon" => Ok(Self::Mon),
            "tue" => Ok(Self::Tue),
            "wed" => Ok(Self::Wed),
            "thu" => Ok(Self::Thu),
            "fri" => Ok(Self::Fri),
            "sat" => Ok(Self::Sat),
            _ => Err(ParseError::WirelessTimeWindow),
        }
    }
}

impl fmt::Display for WirelessWeekday {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Sun => "sun",
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
        })
    }
}

/// Time since midnight at each endpoint, with optional weekday restrictions.
/// Each endpoint is bounded to one day; decoding does not assume that a window
/// cannot cross midnight. An omitted weekday list is distinct from seven names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WirelessTimeWindow {
    /// Start offset from midnight.
    start: RouterOsDuration,
    /// End offset from midnight.
    end: RouterOsDuration,
    /// Explicit weekday restrictions, preserving their wire order.
    days: Vec<WirelessWeekday>,
}

impl WirelessTimeWindow {
    /// Return the starting offset from midnight.
    #[must_use]
    pub const fn start(&self) -> RouterOsDuration {
        self.start
    }

    /// Return the ending offset from midnight.
    #[must_use]
    pub const fn end(&self) -> RouterOsDuration {
        self.end
    }

    /// Return explicitly selected weekdays; empty means none were specified.
    #[must_use]
    pub fn days(&self) -> &[WirelessWeekday] {
        &self.days
    }
}

impl FromStr for WirelessTimeWindow {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split(',');
        let (start, end) = parts
            .next()
            .and_then(|window| window.split_once('-'))
            .ok_or(ParseError::WirelessTimeWindow)?;
        let start: RouterOsDuration = start.parse().map_err(|_| ParseError::WirelessTimeWindow)?;
        let end: RouterOsDuration = end.parse().map_err(|_| ParseError::WirelessTimeWindow)?;
        if start.as_duration() > Duration::from_secs(86_400) || end.as_duration() > Duration::from_secs(86_400) {
            return Err(ParseError::WirelessTimeWindow);
        }
        Ok(Self {
            start,
            end,
            days: parts.map(str::parse).collect::<Result<_, _>>()?,
        })
    }
}

impl fmt::Display for WirelessTimeWindow {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}-{}", self.start, self.end)?;
        for day in &self.days {
            write!(formatter, ",{day}")?;
        }
        Ok(())
    }
}

impl TryFrom<String> for WirelessTimeWindow {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<WirelessTimeWindow> for String {
    fn from(value: WirelessTimeWindow) -> Self {
        value.to_string()
    }
}
