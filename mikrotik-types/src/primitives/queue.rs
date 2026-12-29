// SPDX-License-Identifier: MIT OR Apache-2.0

//! Names shared by queue configuration and generated DHCP queues.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::parse_non_empty;

/// A nonempty queue discipline name, preserving built-in or custom spelling.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct QueueTypeName(String);
impl QueueTypeName {
    /// Return the exact queue type name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl FromStr for QueueTypeName {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        parse_non_empty(wire).map(Self)
    }
}
impl TryFrom<String> for QueueTypeName {
    type Error = ParseError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<QueueTypeName> for String {
    fn from(value: QueueTypeName) -> Self {
        value.0
    }
}
impl fmt::Display for QueueTypeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
