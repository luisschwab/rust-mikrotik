// SPDX-License-Identifier: MIT OR Apache-2.0

//! TCP flags accepted by the traffic generator.

use alloc::string::String;
use core::convert::Infallible;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

/// A named TCP header flag shared by packet templates and captured packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpFlag {
    /// Finish the connection.
    Fin,
    /// Synchronize sequence numbers.
    Syn,
    /// Reset the connection.
    Rst,
    /// Push buffered data.
    Psh,
    /// Acknowledge received data.
    Ack,
    /// Mark the urgent pointer valid.
    Urg,
    /// Echo explicit congestion notification.
    Ece,
    /// Congestion window reduced.
    Cwr,
    /// An additional wire name not yet observed in the catalog.
    Unknown(String),
}
impl TcpFlag {
    /// Return the original named flag.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Fin => "fin",
            Self::Syn => "syn",
            Self::Rst => "rst",
            Self::Psh => "psh",
            Self::Ack => "ack",
            Self::Urg => "urg",
            Self::Ece => "ece",
            Self::Cwr => "cwr",
            Self::Unknown(value) => value,
        }
    }
}
impl FromStr for TcpFlag {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "fin" => Self::Fin,
            "syn" => Self::Syn,
            "rst" => Self::Rst,
            "psh" => Self::Psh,
            "ack" => Self::Ack,
            "urg" => Self::Urg,
            "ece" => Self::Ece,
            "cwr" => Self::Cwr,
            value => Self::Unknown(value.into()),
        })
    }
}
impl Serialize for TcpFlag {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for TcpFlag {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
