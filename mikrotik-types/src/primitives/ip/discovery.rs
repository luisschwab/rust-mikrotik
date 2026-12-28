// SPDX-License-Identifier: MIT OR Apache-2.0

//! Neighbor discovery protocols and advertised capabilities.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

/// `RouterOS` discovery protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiscoveryProtocol {
    /// `MikroTik` Neighbor Discovery Protocol.
    Mndp,
    /// Link Layer Discovery Protocol.
    Lldp,
    /// Cisco Discovery Protocol.
    Cdp,
    /// Any discovery protocol this version of the observer does not know yet.
    #[serde(untagged)]
    Unknown(String),
}

impl FromStr for DiscoveryProtocol {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "mndp" => Self::Mndp,
            "lldp" => Self::Lldp,
            "cdp" => Self::Cdp,
            other => Self::Unknown(other.to_owned()),
        })
    }
}

impl fmt::Display for DiscoveryProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Mndp => "mndp",
            Self::Lldp => "lldp",
            Self::Cdp => "cdp",
            Self::Unknown(protocol) => protocol.as_str(),
        })
    }
}

/// LLDP system capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SystemCapability {
    /// Bridge capability.
    Bridge,
    /// WLAN access point capability.
    WlanAp,
    /// Router capability.
    Router,
    /// Station-only capability.
    StationOnly,
    /// Any capability this version of the observer does not know yet.
    #[serde(untagged)]
    Unknown(String),
}

impl FromStr for SystemCapability {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "bridge" => Self::Bridge,
            "wlan-ap" => Self::WlanAp,
            "router" => Self::Router,
            "station-only" => Self::StationOnly,
            other => Self::Unknown(other.to_owned()),
        })
    }
}

impl fmt::Display for SystemCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bridge => "bridge",
            Self::WlanAp => "wlan-ap",
            Self::Router => "router",
            Self::StationOnly => "station-only",
            Self::Unknown(capability) => capability.as_str(),
        })
    }
}
