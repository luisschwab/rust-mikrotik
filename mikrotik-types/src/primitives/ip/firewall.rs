// SPDX-License-Identifier: MIT OR Apache-2.0

//! Port scan detection thresholds and timing.

use alloc::string::String;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::system::RouterOsDuration;

/// Port-scan detector weights and observation interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PortScanDetection {
    /// Accumulated weight required to match a scan.
    pub weight_threshold: u32,
    /// Interval between packets considered part of a scan.
    pub delay_threshold: RouterOsDuration,
    /// Weight assigned to privileged destination ports.
    pub low_port_weight: u32,
    /// Weight assigned to non-privileged destination ports.
    pub high_port_weight: u32,
}

impl FromStr for PortScanDetection {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut parts = value.split(',');
        let error = "invalid port-scan detection parameters";
        let result = Self {
            weight_threshold: parts.next().ok_or(error)?.parse().map_err(|_| error)?,
            delay_threshold: parts.next().ok_or(error)?.parse().map_err(|_| error)?,
            low_port_weight: parts.next().ok_or(error)?.parse().map_err(|_| error)?,
            high_port_weight: parts.next().ok_or(error)?.parse().map_err(|_| error)?,
        };
        if parts.next().is_some() {
            return Err(error);
        }
        Ok(result)
    }
}

impl TryFrom<String> for PortScanDetection {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<PortScanDetection> for String {
    fn from(value: PortScanDetection) -> Self {
        alloc::format!(
            "{},{},{},{}",
            value.weight_threshold,
            value.delay_threshold,
            value.low_port_weight,
            value.high_port_weight
        )
    }
}
