// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/tool/traffic-generator` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::TrafficGeneratorLatencyRange;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/tool/traffic-generator/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficGenerator {
    /// Identifier assigned to the traffic-generator test.
    pub test_id: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum latency bucket tracked by the traffic generator.
    pub latency_distribution_max: Option<RouterOsDuration>,
    /// Interval used for traffic-generator latency measurements.
    pub latency_distribution_measure_interval: Option<TrafficGeneratorLatencyRange>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of latency distribution samples retained.
    pub latency_distribution_samples: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of traffic-generator statistics samples retained.
    pub stats_samples_to_keep: Option<u32>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether out-of-order packets are measured.
    pub measure_out_of_order: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    pub running: Option<bool>,
}

/// A `/tool/traffic-generator/port/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficGeneratorPort {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Port name.
    pub name: Option<String>,
    /// Bound interface.
    pub interface: Option<String>,
    /// Suggested first packet header.
    pub first_header: Option<String>,
    /// Whether the port was created dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the port is invalid in the current guest state.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether the port is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}

/// A `/tool/traffic-generator/stream/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficGeneratorStream {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub row_id: Option<RouterOsId>,
    /// Stream name.
    pub name: Option<String>,
    /// Configured numeric stream ID in `RouterOS` wire syntax.
    pub id: Option<String>,
    /// Transmit port.
    pub port: Option<String>,
    /// Port selected when no explicit transmit port is active.
    pub default_port: Option<String>,
    /// Packet template used for transmission.
    pub tx_template: Option<String>,
    /// Selected CPU core in `RouterOS` wire syntax.
    pub cpu_core: Option<String>,
    /// Configured transmission rate in megabits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mbps: Option<u32>,
    /// Configured transmission rate in packets per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub pps: Option<u32>,
    /// Packet count limit in `RouterOS` wire syntax.
    pub packet_count: Option<String>,
    /// Packet size or size range in `RouterOS` wire syntax.
    pub packet_size: Option<String>,
    /// Whether the stream is invalid in the current guest state.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether the stream is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
