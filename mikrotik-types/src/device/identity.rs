// SPDX-License-Identifier: MIT OR Apache-2.0

//! Durable device serials and topology keys for devices without a serial.

use alloc::string::String;
use core::fmt;
use core::ops::Deref;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// `RouterBOARD` serial number used as the durable device identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DeviceSerial(String);

impl DeviceSerial {
    /// Return the serial-number string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the serial and return its owned representation.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl AsRef<str> for DeviceSerial {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for DeviceSerial {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl fmt::Display for DeviceSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DeviceSerial {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        crate::parse_non_empty(value).map(Self)
    }
}

impl TryFrom<String> for DeviceSerial {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl<'de> Deserialize<'de> for DeviceSerial {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Stable topology identity, including inferred and non-serial nodes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct TopologyNodeKey(String);

impl TopologyNodeKey {
    /// Return the node-key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TopologyNodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for TopologyNodeKey {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        crate::parse_non_empty(value).map(Self)
    }
}

impl From<String> for TopologyNodeKey {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl<'de> Deserialize<'de> for TopologyNodeKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl From<DeviceSerial> for TopologyNodeKey {
    fn from(serial: DeviceSerial) -> Self {
        Self(serial.0)
    }
}
