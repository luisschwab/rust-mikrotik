// SPDX-License-Identifier: MIT OR Apache-2.0

//! IPv4 pool address sets with lossless wire spelling and semantic comparison.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use super::IpPrefix;
use crate::ParseError;

/// Inclusive IPv4 address interval used by a pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4PoolInterval {
    /// Inclusive first validated address.
    first: Ipv4Addr,
    /// Inclusive last validated address.
    last: Ipv4Addr,
}

impl Ipv4PoolInterval {
    /// First address included in the interval.
    #[must_use]
    pub const fn first(self) -> Ipv4Addr {
        self.first
    }
    /// Last address included in the interval.
    #[must_use]
    pub const fn last(self) -> Ipv4Addr {
        self.last
    }
}

/// Pool ranges rendered as addresses, inclusive intervals, or CIDR prefixes.
///
/// `RouterOS` may compact a two-address interval into a `/31`. The original wire
/// text is preserved; comparisons can use the normalized address intervals.
/// Empty text represents an empty pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Ipv4PoolRanges {
    /// Original wire text for lossless serialization.
    wire: String,
    /// Parsed intervals in allocation order.
    intervals: Vec<Ipv4PoolInterval>,
}

impl Ipv4PoolRanges {
    /// Validated intervals in the original allocation order.
    #[must_use]
    pub fn intervals(&self) -> &[Ipv4PoolInterval] {
        &self.intervals
    }

    /// Compare intervals independently of prefix versus range wire spelling.
    #[must_use]
    pub fn same_intervals(&self, other: &Self) -> bool {
        self.intervals == other.intervals
    }
}

impl FromStr for Ipv4PoolRanges {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut intervals = Vec::new();
        if !value.is_empty() {
            for part in value.split(',') {
                let part = part.trim();
                let (first, last) = if let Some((first, last)) = part.split_once('-') {
                    (
                        first.parse::<Ipv4Addr>().map_err(|_| ParseError::Ipv4PoolRanges)?,
                        last.parse::<Ipv4Addr>().map_err(|_| ParseError::Ipv4PoolRanges)?,
                    )
                } else if part.contains('/') {
                    let prefix = part.parse::<IpPrefix>().map_err(|_| ParseError::Ipv4PoolRanges)?;
                    let IpAddr::V4(address) = prefix.address() else {
                        return Err(ParseError::Ipv4PoolRanges);
                    };
                    let mask = if prefix.prefix_length() == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix.prefix_length())
                    };
                    let network = u32::from(address) & mask;
                    (Ipv4Addr::from(network), Ipv4Addr::from(network | !mask))
                } else {
                    let address = part.parse::<Ipv4Addr>().map_err(|_| ParseError::Ipv4PoolRanges)?;
                    (address, address)
                };
                if first > last {
                    return Err(ParseError::Ipv4PoolRanges);
                }
                intervals.push(Ipv4PoolInterval { first, last });
            }
        }
        Ok(Self {
            wire: value.to_owned(),
            intervals,
        })
    }
}

impl TryFrom<String> for Ipv4PoolRanges {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<Ipv4PoolRanges> for String {
    fn from(value: Ipv4PoolRanges) -> Self {
        value.wire
    }
}
impl fmt::Display for Ipv4PoolRanges {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.wire)
    }
}
