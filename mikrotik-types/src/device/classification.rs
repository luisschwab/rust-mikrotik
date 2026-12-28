// SPDX-License-Identifier: MIT OR Apache-2.0

//! Device availability, hardware kind and network role.

use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;

/// Device reachability state from the observer point of view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// `RouterOS` API connection and collection succeeded.
    Reachable,
    /// The device could not be reached.
    Unreachable,
    /// `RouterOS` authentication failed.
    AuthFailed,
    /// The target is reachable but not supported by this collector.
    Unsupported,
}

impl fmt::Display for DeviceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Reachable => "reachable",
            Self::Unreachable => "unreachable",
            Self::AuthFailed => "auth_failed",
            Self::Unsupported => "unsupported",
        })
    }
}

impl FromStr for DeviceStatus {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "reachable" => Ok(Self::Reachable),
            "unreachable" => Ok(Self::Unreachable),
            "auth_failed" => Ok(Self::AuthFailed),
            "unsupported" => Ok(Self::Unsupported),
            _ => Err(ParseError::DeviceStatus),
        }
    }
}

/// Physical device classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    /// Router appliance.
    Router,
    /// Ethernet switch appliance.
    Switch,
    /// Wireless, cellular, `IoT`, or 60 GHz radio appliance.
    Radio,
}

impl DeviceKind {
    /// Return the uppercase label used by fleet interfaces.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Router => "ROUTER",
            Self::Switch => "SWITCH",
            Self::Radio => "RADIO",
        }
    }
}

impl fmt::Display for DeviceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Router => "router",
            Self::Switch => "switch",
            Self::Radio => "radio",
        })
    }
}

impl FromStr for DeviceKind {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "router" => Ok(Self::Router),
            "switch" => Ok(Self::Switch),
            "radio" => Ok(Self::Radio),
            _ => Err(ParseError::DeviceKind),
        }
    }
}

/// Operator-assigned device role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    /// Role has not been assigned.
    Unknown,
    /// BGP edge or route server.
    BgpRouter,
    /// Core router.
    CoreRouter,
    /// Customer router.
    CustomerRouter,
    /// Switch.
    Switch,
    /// Radio.
    Radio,
}

impl DeviceRole {
    /// Return the physical kind implied by this operator-assigned role.
    #[must_use]
    pub const fn kind(self) -> Option<DeviceKind> {
        match self {
            Self::Unknown => None,
            Self::BgpRouter | Self::CoreRouter | Self::CustomerRouter => Some(DeviceKind::Router),
            Self::Switch => Some(DeviceKind::Switch),
            Self::Radio => Some(DeviceKind::Radio),
        }
    }
}

impl fmt::Display for DeviceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown",
            Self::BgpRouter => "bgp_router",
            Self::CoreRouter => "core_router",
            Self::CustomerRouter => "customer_router",
            Self::Switch => "switch",
            Self::Radio => "radio",
        })
    }
}

impl FromStr for DeviceRole {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "unknown" => Ok(Self::Unknown),
            "bgp_router" => Ok(Self::BgpRouter),
            "core_router" => Ok(Self::CoreRouter),
            "customer_router" => Ok(Self::CustomerRouter),
            "switch" => Ok(Self::Switch),
            "radio" => Ok(Self::Radio),
            _ => Err(ParseError::DeviceRole),
        }
    }
}
