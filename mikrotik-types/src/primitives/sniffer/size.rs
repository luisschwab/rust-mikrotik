// SPDX-License-Identifier: MIT OR Apache-2.0

//! Implicit KiB limits returned by the sniffer API.

use alloc::string::String;
use alloc::string::ToString as _;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
/// Sniffer buffer/file limit returned as an implicit KiB count by the binary API.
///
/// Setter arguments accept byte-size suffixes, but `print` returns the numeric
/// KiB count alone. This type prevents treating a 2048 KiB buffer as 2048 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SnifferBufferSize(u64);
impl SnifferBufferSize {
    /// Return the limit in kibibytes.
    #[must_use]
    pub const fn kibibytes(self) -> u64 {
        self.0
    }
    /// Return the limit in bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0 * 1024
    }
}
impl FromStr for SnifferBufferSize {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let kibibytes = value.parse::<u64>().map_err(|_| ParseError::SnifferBufferSize)?;
        if kibibytes > u64::MAX / 1024 {
            return Err(ParseError::SnifferBufferSize);
        }
        Ok(Self(kibibytes))
    }
}
impl TryFrom<String> for SnifferBufferSize {
    type Error = ParseError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<SnifferBufferSize> for String {
    fn from(value: SnifferBufferSize) -> Self {
        value.0.to_string()
    }
}
impl fmt::Display for SnifferBufferSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
