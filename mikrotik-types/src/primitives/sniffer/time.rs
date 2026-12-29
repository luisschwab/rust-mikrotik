// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact decimal elapsed capture timestamps.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
/// Elapsed capture time rendered as decimal seconds, without floating-point rounding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SnifferTimestamp(Duration);
impl SnifferTimestamp {
    /// Convert the integer milliseconds returned by `/tool/sniffer/packet/get`.
    #[must_use]
    pub const fn from_milliseconds(value: u64) -> Self {
        Self(Duration::from_millis(value))
    }

    /// Return elapsed time since capture began.
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        self.0
    }
}
impl FromStr for SnifferTimestamp {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (seconds, fraction) = value
            .split_once('.')
            .map_or((value, None), |(seconds, fraction)| (seconds, Some(fraction)));
        if seconds.is_empty() || !seconds.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ParseError::SnifferTimestamp);
        }
        let seconds = seconds.parse::<u64>().map_err(|_| ParseError::SnifferTimestamp)?;
        let nanoseconds = if let Some(fraction) = fraction {
            if fraction.is_empty() || fraction.len() > 9 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ParseError::SnifferTimestamp);
            }
            let mut nanos = fraction.parse::<u32>().map_err(|_| ParseError::SnifferTimestamp)?;
            for _ in fraction.len()..9 {
                nanos *= 10;
            }
            nanos
        } else {
            0
        };
        Ok(Self(Duration::new(seconds, nanoseconds)))
    }
}
impl TryFrom<String> for SnifferTimestamp {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<SnifferTimestamp> for String {
    fn from(value: SnifferTimestamp) -> Self {
        value.to_string()
    }
}
impl fmt::Display for SnifferTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nanos = self.0.subsec_nanos();
        if nanos == 0 {
            return write!(f, "{}", self.0.as_secs());
        }
        let mut digits = 9;
        let mut fraction = nanos;
        while fraction % 10 == 0 {
            fraction /= 10;
            digits -= 1;
        }
        write!(f, "{}.{fraction:0digits$}", self.0.as_secs())
    }
}
