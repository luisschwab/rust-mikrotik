// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/traceroute`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::PacketLossPercentage;
use crate::primitives::RoundTripMilliseconds;
use crate::primitives::TracerouteLatency;

/// Response row from a bounded `/tool/traceroute` operation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TracerouteHop {
    /// Native per-hop diagnostic text; successful responses may contain an empty string.
    pub status: Option<String>,

    /// Response section index; updates may include more than one row per hop.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Address of a responding hop; absent while pending or timed out.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    pub address: Option<IpAddr>,
    /// Number of probes sent to this hop.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub sent: Option<u64>,
    /// Packet loss in percent for this hop.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub loss: Option<PacketLossPercentage>,
    /// Most recent measurement or the explicit timeout state.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last: Option<TracerouteLatency>,
    /// Mean response latency in milliseconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub avg: Option<RoundTripMilliseconds>,
    /// Best response latency in milliseconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub best: Option<RoundTripMilliseconds>,
    /// Worst response latency in milliseconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub worst: Option<RoundTripMilliseconds>,
    /// Standard deviation of response latency in milliseconds.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub std_dev: Option<RoundTripMilliseconds>,
    /// Hop failure or termination text, such as exceeding the hop limit.
    pub error: Option<String>,
}
