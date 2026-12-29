// SPDX-License-Identifier: MIT OR Apache-2.0

//! Directional counters without guessing view-dependent orientation.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
/// Two directional sniffer counters in the API's `first/second` wire order.
///
/// Host and connection views define the two directions relative to their own
/// endpoints. Values retain that order without inventing a global RX/TX meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SnifferCounterPair {
    /// First directional counter.
    first: u64,
    /// Second directional counter.
    second: u64,
}
impl SnifferCounterPair {
    /// Return both counters in the API's reported order.
    #[must_use]
    pub const fn components(self) -> (u64, u64) {
        (self.first, self.second)
    }
}
impl FromStr for SnifferCounterPair {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (first, second) = value.split_once('/').ok_or(ParseError::SnifferCounterPair)?;
        let parse = |value: &str| {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ParseError::SnifferCounterPair);
            }
            value.parse::<u64>().map_err(|_| ParseError::SnifferCounterPair)
        };
        Ok(Self {
            first: parse(first)?,
            second: parse(second)?,
        })
    }
}
impl TryFrom<String> for SnifferCounterPair {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<SnifferCounterPair> for String {
    fn from(value: SnifferCounterPair) -> Self {
        value.to_string()
    }
}
impl fmt::Display for SnifferCounterPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.first, self.second)
    }
}
