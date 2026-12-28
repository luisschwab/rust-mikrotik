// SPDX-License-Identifier: MIT OR Apache-2.0

//! Neighbor reachability states with support for unknown wire values.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

/// `RouterOS` ARP entry status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArpStatus {
    /// Static or permanent entry.
    Permanent,
    /// Entry is reachable.
    Reachable,
    /// Entry is stale.
    Stale,
    /// Entry is in delay state.
    Delay,
    /// Any ARP status this version of the observer does not know yet.
    #[serde(untagged)]
    Unknown(String),
}

impl FromStr for ArpStatus {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "permanent" => Self::Permanent,
            "reachable" => Self::Reachable,
            "stale" => Self::Stale,
            "delay" => Self::Delay,
            other => Self::Unknown(other.to_owned()),
        })
    }
}

impl fmt::Display for ArpStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Permanent => f.write_str("permanent"),
            Self::Reachable => f.write_str("reachable"),
            Self::Stale => f.write_str("stale"),
            Self::Delay => f.write_str("delay"),
            Self::Unknown(value) => f.write_str(value),
        }
    }
}
