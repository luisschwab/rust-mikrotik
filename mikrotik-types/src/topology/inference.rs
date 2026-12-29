// SPDX-License-Identifier: MIT OR Apache-2.0

//! Evidence for inferred devices and failed neighbor crawls.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::api::ip::Neighbor;
use crate::device::TopologyNodeKey;
use crate::primitives::interface::InterfaceName;
use crate::primitives::ip::MacAddress;
use crate::primitives::system::RouterOsVersion;

/// Device evidence inferred from another router's neighbor table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferredDevice {
    /// Neighbor management address.
    pub management_address: Option<IpAddr>,
    /// Neighbor identity or hostname.
    pub identity: Option<String>,
    /// Neighbor board, when reported.
    pub board: Option<String>,
    /// Neighbor platform, when reported.
    pub platform: Option<String>,
    /// Neighbor `RouterOS` version, when reported.
    pub version: Option<RouterOsVersion>,
    /// Neighbor MAC address, when reported.
    pub mac_address: Option<MacAddress>,
    /// Reason this inferred device could not be collected, when known.
    pub failure: Option<InferredDeviceFailure>,
}

/// Known failure reason for an inferred node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InferredDeviceFailure {
    /// `RouterOS` rejected the configured credentials.
    WrongCredentials,
    /// The device is reachable but refused the `RouterOS` API TCP connection.
    #[serde(alias = "api_disabled")]
    ApiRefused,
    /// The device was discovered but could not be reached or collected.
    Unreachable,
}

/// Evidence for a crawl target that failed after being discovered from a neighbor row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedNeighborCrawl {
    /// Neighbor row that produced the failed target.
    pub neighbor: Neighbor,
    /// Collected node that discovered the failed target.
    pub local_node: TopologyNodeKey,
    /// Interface on the collected node where the failed target was discovered.
    pub local_interface: Option<InterfaceName>,
    /// Failure reason to attach to the inferred node.
    pub failure: InferredDeviceFailure,
}

/// Neighbor discovery evidence retained for a target that may fail later.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferredNeighborEvidence {
    /// Neighbor row that identified the target.
    pub neighbor: Neighbor,
    /// Collected node that discovered the target.
    pub local_node: TopologyNodeKey,
    /// Interface on the collected node where the target was discovered.
    pub local_interface: Option<InterfaceName>,
}
