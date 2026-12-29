// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serial port references shared by PPP interfaces and remote-access services.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::RouterOsId;
use crate::parse_non_empty;

/// Configured serial port name, independent of Ethernet interface names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SerialPortName(String);
impl FromStr for SerialPortName {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse_non_empty(value).map(Self)
    }
}
impl fmt::Display for SerialPortName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for SerialPortName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Named serial port or API identifier, including the explicit unassigned sentinel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum SerialPortReference {
    /// No port is assigned; CHR prints `*FFFFFFFF`.
    Unassigned,
    /// Serial port selected by API row ID.
    Id(RouterOsId),
    /// Serial port selected by its configured name.
    Name(SerialPortName),
}
impl FromStr for SerialPortReference {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("*FFFFFFFF") {
            Ok(Self::Unassigned)
        } else if value.starts_with('*') {
            value.parse().map(Self::Id)
        } else {
            value.parse().map(Self::Name)
        }
    }
}
impl TryFrom<String> for SerialPortReference {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<SerialPortReference> for String {
    fn from(value: SerialPortReference) -> Self {
        value.to_string()
    }
}
impl fmt::Display for SerialPortReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unassigned => f.write_str("*FFFFFFFF"),
            Self::Id(value) => value.fmt(f),
            Self::Name(value) => value.fmt(f),
        }
    }
}
