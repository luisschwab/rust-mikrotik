// SPDX-License-Identifier: MIT OR Apache-2.0

//! DHCP client, reconfiguration and lease states.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

/// DHCP client binding and negotiation state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DhcpClientStatus {
    /// A lease is assigned.
    Bound,
    /// Discovering DHCP servers.
    #[serde(alias = "searching...")]
    Searching,
    /// Waiting for acknowledgement of a requested lease.
    #[serde(alias = "requesting...")]
    Requesting,
    /// Renewing the current lease.
    #[serde(alias = "renewing...")]
    Renewing,
    /// Seeking another server for the current lease.
    #[serde(alias = "rebinding...")]
    Rebinding,
    /// The client is stopped.
    Stopped,
    /// The client is releasing its lease.
    Stopping,
    /// Negotiation failed.
    Error,
    /// Preserve an unfamiliar status from another release.
    #[serde(untagged)]
    Unknown(String),
}
impl FromStr for DhcpClientStatus {
    type Err = Infallible;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        Ok(match wire {
            "bound" => Self::Bound,
            "searching" | "searching..." => Self::Searching,
            "requesting" | "requesting..." => Self::Requesting,
            "renewing" | "renewing..." => Self::Renewing,
            "rebinding" | "rebinding..." => Self::Rebinding,
            "stopped" => Self::Stopped,
            "stopping" => Self::Stopping,
            "error" => Self::Error,
            other => Self::Unknown(other.to_owned()),
        })
    }
}
impl fmt::Display for DhcpClientStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bound => "bound",
            Self::Searching => "searching",
            Self::Requesting => "requesting",
            Self::Renewing => "renewing",
            Self::Rebinding => "rebinding",
            Self::Stopped => "stopped",
            Self::Stopping => "stopping",
            Self::Error => "error",
            Self::Unknown(wire) => wire,
        })
    }
}

/// Server-side DHCP reconfiguration progress, including future wire labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DhcpReconfigureStatus {
    /// An authenticated force-renew message is waiting to be sent.
    #[serde(rename = "Waiting to send FORCERENEW")]
    WaitingToSendForceRenew,
    /// A `DHCPv6` reconfiguration message awaits the client's response.
    #[serde(rename = "RECONFIGURE sent, waiting for response")]
    WaitingForReconfigureResponse,
    /// Preserve a progress label not yet captured by the regression fixtures.
    #[serde(untagged)]
    Unknown(String),
}

impl FromStr for DhcpReconfigureStatus {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "Waiting to send FORCERENEW" => Self::WaitingToSendForceRenew,
            "RECONFIGURE sent, waiting for response" => Self::WaitingForReconfigureResponse,
            other => Self::Unknown(other.to_owned()),
        })
    }
}

impl fmt::Display for DhcpReconfigureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WaitingToSendForceRenew => "Waiting to send FORCERENEW",
            Self::WaitingForReconfigureResponse => "RECONFIGURE sent, waiting for response",
            Self::Unknown(value) => value,
        })
    }
}

/// `RouterOS` DHCP lease status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DhcpLeaseStatus {
    /// Lease is bound.
    Bound,
    /// Lease is waiting.
    Waiting,
    /// Lease was offered.
    Offered,
    /// Lease is busy.
    Busy,
    /// Any DHCP lease status this version of the observer does not know yet.
    #[serde(untagged)]
    Unknown(String),
}

impl FromStr for DhcpLeaseStatus {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "bound" => Self::Bound,
            "waiting" => Self::Waiting,
            "offered" => Self::Offered,
            "busy" => Self::Busy,
            other => Self::Unknown(other.to_owned()),
        })
    }
}

impl fmt::Display for DhcpLeaseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bound => f.write_str("bound"),
            Self::Waiting => f.write_str("waiting"),
            Self::Offered => f.write_str("offered"),
            Self::Busy => f.write_str("busy"),
            Self::Unknown(value) => f.write_str(value),
        }
    }
}
