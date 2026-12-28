// SPDX-License-Identifier: MIT OR Apache-2.0

//! Explicit unlimited signal grace differs from a finite duration.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::ParseError;
use crate::primitives::RouterOsDuration;

/// Time permitted outside a wireless rule's signal range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum WirelessSignalGrace {
    /// Permit the signal to remain outside the range indefinitely.
    Always,
    /// Permit a finite grace interval.
    Duration(RouterOsDuration),
}

impl FromStr for WirelessSignalGrace {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "always" {
            return Ok(Self::Always);
        }
        match value.parse() {
            Ok(duration @ RouterOsDuration::Finite(_)) => Ok(Self::Duration(duration)),
            _ => Err(ParseError::WirelessSignalGrace),
        }
    }
}

impl fmt::Display for WirelessSignalGrace {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Always => formatter.write_str("always"),
            Self::Duration(duration) => duration.fmt(formatter),
        }
    }
}

impl TryFrom<String> for WirelessSignalGrace {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<WirelessSignalGrace> for String {
    fn from(value: WirelessSignalGrace) -> Self {
        value.to_string()
    }
}
