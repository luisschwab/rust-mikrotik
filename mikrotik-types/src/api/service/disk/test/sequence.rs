// SPDX-License-Identifier: MIT OR Apache-2.0

//! Numbered disk test samples and aggregate totals.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

/// Native disk-test sequence number or aggregate `TOT` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum DiskTestSequence {
    /// Aggregate test statistics.
    Total,
    /// A numbered test sample.
    Sample(u32),
}
impl fmt::Display for DiskTestSequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Total => formatter.write_str("TOT"),
            Self::Sample(index) => index.fmt(formatter),
        }
    }
}
impl FromStr for DiskTestSequence {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "TOT" {
            Ok(Self::Total)
        } else {
            value
                .parse()
                .map(Self::Sample)
                .map_err(|_| "invalid disk-test sequence")
        }
    }
}
impl TryFrom<String> for DiskTestSequence {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<DiskTestSequence> for String {
    fn from(value: DiskTestSequence) -> Self {
        value.to_string()
    }
}
