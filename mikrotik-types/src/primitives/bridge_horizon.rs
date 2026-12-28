// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bridge split-horizon identifiers and their explicit disabled sentinel.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::num::ParseIntError;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

/// A bridge forwarding group or the native `none` sentinel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum BridgeHorizon {
    /// Split-horizon filtering is not configured.
    None,
    /// Ports sharing this group do not forward to one another.
    Group(u32),
}
impl FromStr for BridgeHorizon {
    type Err = ParseIntError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        if wire == "none" {
            Ok(Self::None)
        } else {
            wire.parse().map(Self::Group)
        }
    }
}
impl TryFrom<String> for BridgeHorizon {
    type Error = ParseIntError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<BridgeHorizon> for String {
    fn from(value: BridgeHorizon) -> Self {
        value.to_string()
    }
}
impl fmt::Display for BridgeHorizon {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str("none"),
            Self::Group(value) => value.fmt(formatter),
        }
    }
}
