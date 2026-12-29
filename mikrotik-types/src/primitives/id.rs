// SPDX-License-Identifier: MIT OR Apache-2.0

//! Internal row identifiers with the `RouterOS` asterisk prefix.

use alloc::borrow::ToOwned;
use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use super::ParseError;

/// Internal `RouterOS` row id, for example `*1` or `*8000000D`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RouterOsId(String);

impl RouterOsId {
    /// Return the raw `RouterOS` id string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RouterOsId {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with('*') && value.len() > 1 {
            Ok(Self(value.to_owned()))
        } else {
            Err(ParseError::RouterOsId)
        }
    }
}

impl fmt::Display for RouterOsId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RouterOsId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
