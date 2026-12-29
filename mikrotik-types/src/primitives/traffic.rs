// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validated traffic-generator measurement values with lossless wire rendering.

use alloc::string::String;
use core::str::FromStr;
use core::time::Duration;

use serde::Deserialize;
use serde::Serialize;

use super::ParseError;
use super::throughput::latency;

/// Fractional diagnostic latency, including `382.us` values printed by CHR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct TrafficGeneratorLatency {
    /// Original rendering retained for serialization.
    wire: String,
    /// Validated finite duration.
    #[serde(skip)]
    duration: Duration,
}
impl TrafficGeneratorLatency {
    /// Return the measured duration.
    #[must_use]
    pub const fn duration(&self) -> Duration {
        self.duration
    }
}
impl FromStr for TrafficGeneratorLatency {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self {
            wire: value.into(),
            duration: latency(value)?,
        })
    }
}
impl<'de> Deserialize<'de> for TrafficGeneratorLatency {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Finite latency-bucket bounds such as `0-16.0ns` or `992.ns-1.01us`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct TrafficGeneratorLatencyRange {
    /// Original rendering retained for serialization.
    wire: String,
    /// Inclusive lower bound.
    #[serde(skip)]
    minimum: Duration,
    /// Reported upper bound.
    #[serde(skip)]
    maximum: Duration,
}
impl TrafficGeneratorLatencyRange {
    /// Return the lower bound.
    #[must_use]
    pub const fn minimum(&self) -> Duration {
        self.minimum
    }
    /// Return the upper bound.
    #[must_use]
    pub const fn maximum(&self) -> Duration {
        self.maximum
    }
}
impl FromStr for TrafficGeneratorLatencyRange {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (minimum, maximum) = value.split_once('-').ok_or(ParseError::RouterOsDurationRange)?;
        let minimum = if minimum == "0" {
            Duration::ZERO
        } else {
            latency(minimum)?
        };
        let maximum = latency(maximum)?;
        if minimum > maximum {
            return Err(ParseError::RouterOsDurationRange);
        }
        Ok(Self {
            wire: value.into(),
            minimum,
            maximum,
        })
    }
}
impl<'de> Deserialize<'de> for TrafficGeneratorLatencyRange {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Signed finite loss ratio with its percent suffix and original padding.
/// Negative values occur when duplicate replies exceed transmitted packets.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct TrafficGeneratorLossRatio {
    /// Original padded wire value.
    wire: String,
    /// Validated percentage.
    #[serde(skip)]
    percentage: f64,
}
impl TrafficGeneratorLossRatio {
    /// Return the validated percentage as a number.
    #[must_use]
    pub fn as_percent(&self) -> f64 {
        self.percentage
    }
}
impl FromStr for TrafficGeneratorLossRatio {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let percentage = value
            .trim()
            .strip_suffix('%')
            .ok_or(ParseError::PacketLossPercentage)?
            .parse::<f64>()
            .map_err(|_| ParseError::PacketLossPercentage)?;
        if !percentage.is_finite() {
            return Err(ParseError::PacketLossPercentage);
        }
        Ok(Self {
            wire: value.into(),
            percentage,
        })
    }
}
impl<'de> Deserialize<'de> for TrafficGeneratorLossRatio {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// Statistics sample number or the aggregate `TOT` progress record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficGeneratorSequence {
    /// One numbered measurement interval.
    Sample(u64),
    /// Aggregate counters across streams.
    Total,
}
impl Serialize for TrafficGeneratorSequence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Total => serializer.serialize_str("TOT"),
            Self::Sample(sample) => serializer.collect_str(sample),
        }
    }
}
impl<'de> Deserialize<'de> for TrafficGeneratorSequence {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = String::deserialize(deserializer)?;
        if wire == "TOT" {
            return Ok(Self::Total);
        }
        if wire.is_empty() || !wire.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(serde::de::Error::custom("invalid traffic-generator sample sequence"));
        }
        wire.parse().map(Self::Sample).map_err(serde::de::Error::custom)
    }
}
