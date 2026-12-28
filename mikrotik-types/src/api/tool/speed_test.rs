// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/speed-test`.

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::RouterOsDuration;
use crate::primitives::SpeedTestLatencySummary;
use crate::primitives::SpeedTestLoss;
use crate::primitives::SpeedTestPhase;
use crate::primitives::SpeedTestThroughputResult;

/// Progress and result rows from `/tool/speed-test`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SpeedTestProgress {
    /// Progress section index.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Current test phase.
    pub status: Option<SpeedTestPhase>,
    /// Estimated time remaining.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub time_remaining: Option<RouterOsDuration>,
    /// Minimum, average, and maximum ping latency.
    pub ping_min_avg_max: Option<SpeedTestLatencySummary>,
    /// Minimum, average, and maximum jitter.
    pub jitter_min_avg_max: Option<SpeedTestLatencySummary>,
    /// Packet-loss percentage and counted packets.
    pub loss: Option<SpeedTestLoss>,
    /// TCP receive rate and CPU loads, or a test failure.
    pub tcp_download: Option<SpeedTestThroughputResult>,
    /// TCP send rate and CPU loads, or a test failure.
    pub tcp_upload: Option<SpeedTestThroughputResult>,
    /// UDP receive rate and CPU loads, or a test failure.
    pub udp_download: Option<SpeedTestThroughputResult>,
    /// UDP send rate and CPU loads, or a test failure.
    pub udp_upload: Option<SpeedTestThroughputResult>,
}
