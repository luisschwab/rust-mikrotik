// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/traffic-generator/stats/latency-distribution/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::PacketLossPercentage;
use crate::primitives::TrafficGeneratorLatency;
use crate::primitives::TrafficGeneratorLatencyRange;
use crate::primitives::TrafficGeneratorLossRatio;
use crate::primitives::TrafficGeneratorSequence;

/// Response row from `/tool/traffic-generator/stats/latency-distribution/print`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficGeneratorLatencyDistribution {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Counter value for this statistic row.
    pub count: Option<u64>,
    /// Latency bucket represented by this traffic-generator row.
    pub latency: Option<TrafficGeneratorLatencyRange>,
    /// Share of samples that fell into this latency bucket.
    pub share: Option<PacketLossPercentage>,
}

/// Replies from traffic-generator port, stream, raw statistics, and `quick`.
///
/// Counters are shared across these endpoints. Port-specific and timing fields
/// are absent from stream-only or not-yet-measured progress records.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficGeneratorStatistics {
    /// Internal statistics row ID, absent from quick progress.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub row_id: Option<RouterOsId>,
    /// Progress section index, absent from stored statistics.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Numeric traffic stream identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub id: Option<u8>,
    /// Numbered measurement or aggregate progress record.
    pub seq: Option<TrafficGeneratorSequence>,
    /// Printed traffic-generator port and interface reference.
    pub port: Option<String>,
    /// Transmitted packet count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_packet: Option<u64>,
    /// Transmitted byte count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_byte: Option<u64>,
    /// Transmit rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_rate: Option<u64>,
    /// Received recognized packet count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_packet: Option<u64>,
    /// Received recognized byte count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_byte: Option<u64>,
    /// Receive rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_rate: Option<u64>,
    /// Received unrecognized packet count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_unk_packet: Option<u64>,
    /// Received unrecognized byte count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_unk_byte: Option<u64>,
    /// Unrecognized receive rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_unk_rate: Option<u64>,
    /// Out-of-order packet count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_ooo: Option<u64>,
    /// Packets with bad checksums.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_bad_csum: Option<u64>,
    /// Signed packet difference; duplicated responses can exceed transmitted packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lost_packet: Option<i64>,
    /// Signed byte difference; received framing can exceed transmitted bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lost_byte: Option<i64>,
    /// Reported lost rate in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub lost_rate: Option<u64>,
    /// Packet-loss percentage, including original wire padding.
    pub lost_ratio: Option<TrafficGeneratorLossRatio>,
    /// Minimum measured latency.
    pub lat_min: Option<TrafficGeneratorLatency>,
    /// Average measured latency.
    pub lat_avg: Option<TrafficGeneratorLatency>,
    /// Maximum measured latency.
    pub lat_max: Option<TrafficGeneratorLatency>,
    /// Measured latency variation.
    pub jitter: Option<TrafficGeneratorLatency>,
}
