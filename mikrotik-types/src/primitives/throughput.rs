// SPDX-License-Identifier: MIT OR Apache-2.0

//! Composite values emitted by `RouterOS` speed-test diagnostics.

use alloc::string::String;
use core::str::FromStr;
use core::time::Duration;

use serde::Deserialize;
use serde::Serialize;

use super::BandwidthTestStatus;
use super::PacketLossPercentage;
use super::ParseError;
use super::RouterOsDuration;

/// Minimum, average, and maximum diagnostic latency, retaining the wire text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct SpeedTestLatencySummary {
    /// Original rendering retained for lossless wire serialization.
    wire: String,
    /// Minimum observed latency.
    #[serde(skip)]
    minimum: Duration,
    /// Average observed latency.
    #[serde(skip)]
    average: Duration,
    /// Maximum observed latency.
    #[serde(skip)]
    maximum: Duration,
}
impl SpeedTestLatencySummary {
    /// Minimum observed latency.
    #[must_use]
    pub const fn minimum(&self) -> Duration {
        self.minimum
    }
    /// Average observed latency.
    #[must_use]
    pub const fn average(&self) -> Duration {
        self.average
    }
    /// Maximum observed latency.
    #[must_use]
    pub const fn maximum(&self) -> Duration {
        self.maximum
    }
}
impl FromStr for SpeedTestLatencySummary {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split('/').map(str::trim);
        let minimum = latency(parts.next().ok_or(ParseError::SpeedTestLatency)?)?;
        let average = latency(parts.next().ok_or(ParseError::SpeedTestLatency)?)?;
        let maximum = latency(parts.next().ok_or(ParseError::SpeedTestLatency)?)?;
        if parts.next().is_some() || minimum > average || average > maximum {
            return Err(ParseError::SpeedTestLatency);
        }
        Ok(Self {
            wire: value.into(),
            minimum,
            average,
            maximum,
        })
    }
}
impl<'de> Deserialize<'de> for SpeedTestLatencySummary {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Summary latencies render fractional units unlike ordinary compact RTT values.
pub(super) fn latency(value: &str) -> Result<Duration, ParseError> {
    if let Ok(RouterOsDuration::Finite(duration)) = value.parse() {
        return Ok(duration);
    }
    for (unit, multiplier) in [("ms", 0.001), ("us", 0.000_001), ("ns", 0.000_000_001), ("s", 1.0)] {
        if let Some(number) = value.strip_suffix(unit) {
            if !number.bytes().next().is_some_and(|byte| byte.is_ascii_digit()) {
                return Err(ParseError::SpeedTestLatency);
            }
            let number = number.parse::<f64>().map_err(|_| ParseError::SpeedTestLatency)?;
            return Duration::try_from_secs_f64(number * multiplier).map_err(|_| ParseError::SpeedTestLatency);
        }
    }
    Err(ParseError::SpeedTestLatency)
}

/// Reported loss percentage with its counted lost and sent packets.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct SpeedTestLoss {
    /// Original rendering retained for lossless wire serialization.
    wire: String,
    /// Printed percentage; its rounding need not exactly equal the ratio.
    #[serde(skip)]
    percentage: PacketLossPercentage,
    /// Number of lost packets.
    #[serde(skip)]
    lost: u64,
    /// Number of sent packets.
    #[serde(skip)]
    sent: u64,
}
impl SpeedTestLoss {
    /// Number of lost packets.
    #[must_use]
    pub const fn lost(&self) -> u64 {
        self.lost
    }
    /// Number of sent packets.
    #[must_use]
    pub const fn sent(&self) -> u64 {
        self.sent
    }
    /// Reported loss percentage with the original rounding.
    #[must_use]
    pub const fn percentage(&self) -> &PacketLossPercentage {
        &self.percentage
    }
}
impl FromStr for SpeedTestLoss {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (percentage, ratio) = value.split_once("% (").ok_or(ParseError::SpeedTestLoss)?;
        let percentage = percentage.parse().map_err(|_| ParseError::SpeedTestLoss)?;
        let ratio = ratio.strip_suffix(')').ok_or(ParseError::SpeedTestLoss)?;
        let (lost, sent) = ratio.split_once('/').ok_or(ParseError::SpeedTestLoss)?;
        if ![lost, sent]
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(ParseError::SpeedTestLoss);
        }
        let lost = lost.parse().map_err(|_| ParseError::SpeedTestLoss)?;
        let sent = sent.parse().map_err(|_| ParseError::SpeedTestLoss)?;
        if lost > sent {
            return Err(ParseError::SpeedTestLoss);
        }
        Ok(Self {
            wire: value.into(),
            percentage,
            lost,
            sent,
        })
    }
}
impl<'de> Deserialize<'de> for SpeedTestLoss {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// One speed-test throughput value and optional router CPU percentages.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct SpeedTestThroughput {
    /// Original rendering retained for lossless wire serialization.
    wire: String,
    /// Normalized measured rate in bits per second.
    #[serde(skip)]
    bits_per_second: f64,
    /// Local CPU percentage when supplied by `RouterOS`.
    #[serde(skip)]
    local_cpu_load: Option<u8>,
    /// Remote CPU percentage when supplied by `RouterOS`.
    #[serde(skip)]
    remote_cpu_load: Option<u8>,
}
impl SpeedTestThroughput {
    /// Measured rate normalized to bits per second.
    #[must_use]
    pub const fn bits_per_second(&self) -> f64 {
        self.bits_per_second
    }
    /// Reported local router CPU percentage.
    #[must_use]
    pub const fn local_cpu_load(&self) -> Option<u8> {
        self.local_cpu_load
    }
    /// Reported server CPU percentage.
    #[must_use]
    pub const fn remote_cpu_load(&self) -> Option<u8> {
        self.remote_cpu_load
    }
}
impl FromStr for SpeedTestThroughput {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split_whitespace();
        let rate = parts.next().ok_or(ParseError::SpeedTestThroughput)?;
        let mut bits_per_second = None;
        for (unit, multiplier) in [
            ("Gbps", 1_000_000_000.0),
            ("Mbps", 1_000_000.0),
            ("Kbps", 1_000.0),
            ("kbps", 1_000.0),
            ("bps", 1.0),
        ] {
            if let Some(number) = rate.strip_suffix(unit) {
                if !number.bytes().next().is_some_and(|byte| byte.is_ascii_digit()) {
                    return Err(ParseError::SpeedTestThroughput);
                }
                let number = number.parse::<f64>().map_err(|_| ParseError::SpeedTestThroughput)? * multiplier;
                if !number.is_finite() {
                    return Err(ParseError::SpeedTestThroughput);
                }
                bits_per_second = Some(number);
                break;
            }
        }
        let bits_per_second = bits_per_second.ok_or(ParseError::SpeedTestThroughput)?;
        let mut local_cpu_load = None;
        let mut remote_cpu_load = None;
        for part in parts {
            let (field, value) = part.split_once(':').ok_or(ParseError::SpeedTestThroughput)?;
            let value: u8 = value
                .strip_suffix('%')
                .ok_or(ParseError::SpeedTestThroughput)?
                .parse()
                .map_err(|_| ParseError::SpeedTestThroughput)?;
            if value > 100 {
                return Err(ParseError::SpeedTestThroughput);
            }
            let destination = match field {
                "local-cpu-load" => &mut local_cpu_load,
                "remote-cpu-load" => &mut remote_cpu_load,
                _ => return Err(ParseError::SpeedTestThroughput),
            };
            if destination.replace(value).is_some() {
                return Err(ParseError::SpeedTestThroughput);
            }
        }
        Ok(Self {
            wire: value.into(),
            bits_per_second,
            local_cpu_load,
            remote_cpu_load,
        })
    }
}
impl<'de> Deserialize<'de> for SpeedTestThroughput {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A throughput measurement or an explicit failure returned in its place.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum SpeedTestThroughputResult {
    /// Successful measured rate and CPU statistics.
    Measured(SpeedTestThroughput),
    /// An explicitly recognized bandwidth-test failure state.
    Failed(BandwidthTestStatus),
}
impl FromStr for SpeedTestThroughputResult {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Ok(measured) = value.parse() {
            return Ok(Self::Measured(measured));
        }
        let status = value.parse().map_err(|_| ParseError::SpeedTestThroughput)?;
        match status {
            BandwidthTestStatus::CannotStart
            | BandwidthTestStatus::CannotConnect
            | BandwidthTestStatus::RemoteBusy
            | BandwidthTestStatus::Unsupported
            | BandwidthTestStatus::Disconnected
            | BandwidthTestStatus::AuthenticationFailed => Ok(Self::Failed(status)),
            _ => Err(ParseError::SpeedTestThroughput),
        }
    }
}
impl<'de> Deserialize<'de> for SpeedTestThroughputResult {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
