// SPDX-License-Identifier: MIT OR Apache-2.0

//! Byte counts parsed from numeric and scaled sizes.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// `RouterOS` byte count, accepting plain numbers and binary suffixes such as `16k`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouterOsByteSize(u64);

impl RouterOsByteSize {
    /// Return the byte count.
    pub const fn bytes(self) -> u64 {
        self.0
    }
}

impl FromStr for RouterOsByteSize {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let digit_count = value.bytes().take_while(u8::is_ascii_digit).count();
        if digit_count == 0 {
            return Err(ParseError::RouterOsByteSize);
        }

        let (number, suffix) = value.split_at(digit_count);
        let mut bytes = number.parse::<u64>().map_err(|_| ParseError::RouterOsByteSize)?;
        let multiplier = match suffix {
            "" => 1,
            "k" | "K" => 1024,
            "m" | "M" => 1024 * 1024,
            "g" | "G" => 1024 * 1024 * 1024,
            _ => return Err(ParseError::RouterOsByteSize),
        };
        bytes = bytes.checked_mul(multiplier).ok_or(ParseError::RouterOsByteSize)?;

        Ok(Self(bytes))
    }
}

impl fmt::Display for RouterOsByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for RouterOsByteSize {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RouterOsByteSize {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
