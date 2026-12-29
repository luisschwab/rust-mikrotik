// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ping`, `/tool/ping`, `/tool/flood-ping`, `/tool/ping-speed`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::FloodPingLatency;
use crate::primitives::PacketLossPercentage;
use crate::primitives::PingHost;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ping` and the v7 `/tool/ping` alias.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PingResult {
    /// Responding IP host or MAC address, including successful ARP probes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub host: Option<PingHost>,
    /// Zero-based packet sequence number.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub seq: Option<u64>,
    /// Size of a successful response in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub size: Option<u32>,
    /// Time-to-live of a successful response.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ttl: Option<u8>,
    /// Latency of this successful response.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub time: Option<RouterOsDuration>,
    /// Number of packets sent so far.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub sent: Option<u64>,
    /// Number of responses received so far.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub received: Option<u64>,
    /// Cumulative packet loss in percent.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packet_loss: Option<PacketLossPercentage>,
    /// Minimum response latency observed so far.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub min_rtt: Option<RouterOsDuration>,
    /// Mean response latency observed so far.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub avg_rtt: Option<RouterOsDuration>,
    /// Maximum response latency observed so far.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_rtt: Option<RouterOsDuration>,
    /// Timeout or other diagnostic text; omitted for successful responses.
    pub status: Option<String>,
}

/// Finite `/tool/flood-ping` statistics with version-aware RTT wire values.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct FloodPingStatistics {
    /// Position within the progress stream.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Echo requests sent so far.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub sent: Option<u64>,
    /// Echo replies received so far.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub received: Option<u64>,
    /// Minimum round-trip latency in milliseconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub min_rtt: Option<FloodPingLatency>,
    /// Average round-trip latency in milliseconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub avg_rtt: Option<FloodPingLatency>,
    /// Maximum round-trip latency in milliseconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_rtt: Option<FloodPingLatency>,
}

/// Finite `/tool/ping-speed` throughput measurements.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PingSpeedStatistics {
    /// Position within the progress stream.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Average throughput counter as reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub average: Option<u64>,
    /// Current throughput counter as reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub current: Option<u64>,
}
