// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validated packet-loss and round-trip latency wire values.

use alloc::string::String;
use core::convert::Infallible;
use core::fmt;
use core::str::FromStr;
use core::time::Duration;

use serde::Deserialize;
use serde::Serialize;
use serde::Serializer;

use crate::ParseError;
use crate::primitives::system::RouterOsDuration;

/// A finite packet-loss percentage between zero and one hundred.
/// The original decimal text is retained to avoid rounding serialized measurements.
#[derive(Debug, Clone, PartialEq)]
pub struct PacketLossPercentage {
    /// Original decimal wire representation.
    wire: String,
    /// Validated measurement for numerical consumers.
    percent: f64,
}

impl PacketLossPercentage {
    /// Return the validated measurement as a number.
    #[must_use]
    pub const fn as_percent(&self) -> f64 {
        self.percent
    }
}

impl FromStr for PacketLossPercentage {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let number = value.parse::<f64>().map_err(|_| ParseError::PacketLossPercentage)?;
        if !number.is_finite() || !(0.0..=100.0).contains(&number) {
            return Err(ParseError::PacketLossPercentage);
        }
        Ok(Self {
            wire: value.into(),
            percent: number,
        })
    }
}

impl fmt::Display for PacketLossPercentage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.wire)
    }
}

impl Serialize for PacketLossPercentage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PacketLossPercentage {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A finite nonnegative round-trip latency in milliseconds.
/// The original decimal text is retained to avoid rounding serialized measurements.
#[derive(Debug, Clone, PartialEq)]
pub struct RoundTripMilliseconds {
    /// Original decimal wire representation.
    wire: String,
    /// Validated measurement for numerical consumers.
    milliseconds: f64,
}

impl RoundTripMilliseconds {
    /// Return the validated measurement as a number.
    #[must_use]
    pub const fn as_milliseconds(&self) -> f64 {
        self.milliseconds
    }
}

impl FromStr for RoundTripMilliseconds {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let number = value.parse::<f64>().map_err(|_| ParseError::TracerouteLatency)?;
        if !number.is_finite() || number < 0.0 {
            return Err(ParseError::TracerouteLatency);
        }
        Ok(Self {
            wire: value.into(),
            milliseconds: number,
        })
    }
}

impl fmt::Display for RoundTripMilliseconds {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.wire)
    }
}

impl Serialize for RoundTripMilliseconds {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for RoundTripMilliseconds {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Last-hop latency or the explicit timeout state returned by traceroute.
#[derive(Debug, Clone, PartialEq)]
pub enum TracerouteLatency {
    /// A received response with a measured latency.
    Measured(RoundTripMilliseconds),
    /// No response arrived before the hop deadline.
    Timeout,
}

impl FromStr for TracerouteLatency {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "timeout" {
            Ok(Self::Timeout)
        } else {
            value.parse().map(Self::Measured)
        }
    }
}

impl fmt::Display for TracerouteLatency {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => formatter.write_str("timeout"),
            Self::Measured(value) => value.fmt(formatter),
        }
    }
}

impl Serialize for TracerouteLatency {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TracerouteLatency {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Fetch transfer phases, retaining release-specific states rather than discarding them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchStatus {
    /// No transfer phase is selected.
    None,
    /// Establishing the transport connection.
    Connecting,
    /// Sending the request.
    Requesting,
    /// Receiving response data.
    Downloading,
    /// Sending uploaded data.
    Uploading,
    /// Transfer completed successfully.
    Finished,
    /// Transfer failed; a command trap may provide additional context.
    Failed,
    /// A phase not yet recognized by this library.
    Unknown(String),
}

impl FetchStatus {
    /// Return the phase's exact wire text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::None => "none",
            Self::Connecting => "connecting",
            Self::Requesting => "requesting",
            Self::Downloading => "downloading",
            Self::Uploading => "uploading",
            Self::Finished => "finished",
            Self::Failed => "failed",
            Self::Unknown(value) => value,
        }
    }
}

impl FromStr for FetchStatus {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "none" => Self::None,
            "connecting" => Self::Connecting,
            "requesting" => Self::Requesting,
            "downloading" => Self::Downloading,
            "uploading" => Self::Uploading,
            "finished" => Self::Finished,
            "failed" => Self::Failed,
            other => Self::Unknown(other.into()),
        })
    }
}

impl fmt::Display for FetchStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for FetchStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for FetchStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Bandwidth-test lifecycle states, retaining unknown release-specific states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BandwidthTestStatus {
    /// Establishing the server connection.
    Connecting,
    /// The server could not start the requested test.
    CannotStart,
    /// The server could not be reached.
    CannotConnect,
    /// The server has no free test session.
    RemoteBusy,
    /// The requested test is unsupported.
    Unsupported,
    /// The test is exchanging traffic.
    Running,
    /// The test connection was closed.
    Disconnected,
    /// The server rejected authentication.
    AuthenticationFailed,
    /// The bounded test completed.
    Done,
    /// A state not yet recognized by this library.
    Unknown(String),
}
impl BandwidthTestStatus {
    /// Exact `RouterOS` wire state.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Connecting => "connecting",
            Self::CannotStart => "can not start test",
            Self::CannotConnect => "can not connect",
            Self::RemoteBusy => "remote is busy",
            Self::Unsupported => "test unsupported",
            Self::Running => "running",
            Self::Disconnected => "disconnected",
            Self::AuthenticationFailed => "authentication failed",
            Self::Done => "done testing",
            Self::Unknown(value) => value,
        }
    }
}
impl FromStr for BandwidthTestStatus {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "connecting" => Self::Connecting,
            "can not start test" => Self::CannotStart,
            "can not connect" => Self::CannotConnect,
            "remote is busy" => Self::RemoteBusy,
            "test unsupported" => Self::Unsupported,
            "running" => Self::Running,
            "disconnected" => Self::Disconnected,
            "authentication failed" => Self::AuthenticationFailed,
            "done testing" => Self::Done,
            other => Self::Unknown(other.into()),
        })
    }
}
impl fmt::Display for BandwidthTestStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}
impl Serialize for BandwidthTestStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for BandwidthTestStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
/// Current stage of the multi-part speed test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpeedTestPhase {
    /// Latency, jitter, and loss probes.
    Ping,
    /// Receiving TCP test traffic.
    TcpDownload,
    /// Sending TCP test traffic.
    TcpUpload,
    /// Receiving UDP test traffic.
    UdpDownload,
    /// Sending UDP test traffic.
    UdpUpload,
    /// All test stages completed.
    Done,
    /// A phase not yet recognized by this library.
    Unknown(String),
}
impl SpeedTestPhase {
    /// Exact `RouterOS` wire phase.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Ping => "ping",
            Self::TcpDownload => "tcp download",
            Self::TcpUpload => "tcp upload",
            Self::UdpDownload => "udp download",
            Self::UdpUpload => "udp upload",
            Self::Done => "done",
            Self::Unknown(value) => value,
        }
    }
}
impl FromStr for SpeedTestPhase {
    type Err = Infallible;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value {
            "ping" => Self::Ping,
            "tcp download" => Self::TcpDownload,
            "tcp upload" => Self::TcpUpload,
            "udp download" => Self::UdpDownload,
            "udp upload" => Self::UdpUpload,
            "done" => Self::Done,
            other => Self::Unknown(other.into()),
        })
    }
}
impl Serialize for SpeedTestPhase {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}
impl<'de> Deserialize<'de> for SpeedTestPhase {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
/// Flood-ping RTT: bare v6 numbers are milliseconds; v7 includes time units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloodPingLatency {
    /// Original wire rendering, retained without precision loss.
    wire: String,
    /// Finite normalized round-trip duration.
    duration: Duration,
}
impl FloodPingLatency {
    /// Normalized RTT, including microsecond precision on v7.
    #[must_use]
    pub const fn as_duration(&self) -> Duration {
        self.duration
    }
}
impl FromStr for FloodPingLatency {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if !value.bytes().next().is_some_and(|byte| byte.is_ascii_digit()) {
            return Err(ParseError::FloodPingLatency);
        }
        let duration = if value.bytes().all(|byte| byte.is_ascii_digit()) {
            Duration::from_millis(value.parse().map_err(|_| ParseError::FloodPingLatency)?)
        } else {
            match value
                .parse::<RouterOsDuration>()
                .map_err(|_| ParseError::FloodPingLatency)?
            {
                RouterOsDuration::Finite(duration) => duration,
                RouterOsDuration::Never | RouterOsDuration::Infinity | RouterOsDuration::Forever => {
                    return Err(ParseError::FloodPingLatency);
                }
            }
        };
        Ok(Self {
            wire: value.into(),
            duration,
        })
    }
}
impl fmt::Display for FloodPingLatency {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.wire)
    }
}
impl Serialize for FloodPingLatency {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for FloodPingLatency {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
