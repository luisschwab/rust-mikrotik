// SPDX-License-Identifier: MIT OR Apache-2.0

//! Signed clock offsets restricted to less than one day.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::primitives::UtcOffset;

/// `RouterOS` timezone offset in minutes east of UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouterOsTimeZoneOffset(UtcOffset);

impl RouterOsTimeZoneOffset {
    /// Return offset minutes east of UTC.
    pub const fn minutes(self) -> i16 {
        self.0.minutes()
    }
}

impl FromStr for RouterOsTimeZoneOffset {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        UtcOffset::clock(value).map(Self)
    }
}

impl fmt::Display for RouterOsTimeZoneOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Serialize for RouterOsTimeZoneOffset {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for RouterOsTimeZoneOffset {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
