// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact nonnegative MHz values with kHz granularity, without floating-point rounding.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::ParseError;

/// A wireless center frequency or channel width expressed in MHz on the wire.
/// Fractional MHz are preserved as exact integer kHz; radio and license limits
/// are configuration constraints rather than decoding assumptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WirelessMhz(u64);

impl WirelessMhz {
    /// Return the exact value in kHz.
    #[must_use]
    pub const fn as_kilohertz(self) -> u64 {
        self.0
    }
}

impl FromStr for WirelessMhz {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (whole, fraction) = value
            .split_once('.')
            .map_or((value, None), |(whole, part)| (whole, Some(part)));
        if whole.is_empty() || !whole.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ParseError::WirelessMhz);
        }
        let fraction = match fraction {
            None => 0,
            Some(part) if !part.is_empty() && part.len() <= 3 && part.bytes().all(|byte| byte.is_ascii_digit()) => {
                let scale = match part.len() {
                    1 => 100,
                    2 => 10,
                    _ => 1,
                };
                part.parse::<u64>().map_err(|_| ParseError::WirelessMhz)? * scale
            }
            Some(_) => return Err(ParseError::WirelessMhz),
        };
        whole
            .parse::<u64>()
            .ok()
            .and_then(|whole| whole.checked_mul(1000))
            .and_then(|whole| whole.checked_add(fraction))
            .map(Self)
            .ok_or(ParseError::WirelessMhz)
    }
}

impl fmt::Display for WirelessMhz {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0 / 1000)?;
        let fraction = self.0 % 1000;
        if fraction == 0 {
            return Ok(());
        }
        let digits = if fraction % 100 == 0 {
            1
        } else if fraction % 10 == 0 {
            2
        } else {
            3
        };
        let divisor = match digits {
            1 => 100,
            2 => 10,
            _ => 1,
        };
        write!(formatter, ".{:0digits$}", fraction / divisor)
    }
}

impl TryFrom<String> for WirelessMhz {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<WirelessMhz> for String {
    fn from(value: WirelessMhz) -> Self {
        value.to_string()
    }
}
