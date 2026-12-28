// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wireless policy wildcards and the native unassigned interface sentinel.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::InterfaceName;
use crate::primitives::ParseError;

/// Interface selection in legacy wireless policy rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum WirelessInterfaceSelector {
    /// The access-list wildcard.
    Any,
    /// All interfaces selected through the built-in interface list.
    All,
    /// An omitted connection-rule interface, printed as `*FFFFFFFF`.
    Unassigned,
    /// An internal interface reference.
    Id(RouterOsId),
    /// A named interface or interface list.
    Named(InterfaceName),
}

impl FromStr for WirelessInterfaceSelector {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "any" => Ok(Self::Any),
            "all" => Ok(Self::All),
            "*FFFFFFFF" => Ok(Self::Unassigned),
            value if value.starts_with('*') => value.parse().map(Self::Id),
            value => value.parse().map(Self::Named),
        }
    }
}

impl fmt::Display for WirelessInterfaceSelector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => formatter.write_str("any"),
            Self::All => formatter.write_str("all"),
            Self::Unassigned => formatter.write_str("*FFFFFFFF"),
            Self::Id(id) => id.fmt(formatter),
            Self::Named(name) => name.fmt(formatter),
        }
    }
}

impl TryFrom<String> for WirelessInterfaceSelector {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<WirelessInterfaceSelector> for String {
    fn from(value: WirelessInterfaceSelector) -> Self {
        value.to_string()
    }
}
