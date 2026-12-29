// SPDX-License-Identifier: MIT OR Apache-2.0

//! Network topology models.
//!
//! These types describe discovered or operator-curated topology after endpoint
//! rows have been interpreted. They intentionally use stable identifiers and
//! optional evidence fields because LLDP, MNDP, CDP, bridge host tables, and
//! configured metadata expose different amounts of information.

mod inference;
mod lan;
mod link;
mod node;
#[cfg(test)]
mod tests;

pub use inference::FailedNeighborCrawl;
pub use inference::InferredDevice;
pub use inference::InferredDeviceFailure;
pub use inference::InferredNeighborEvidence;
pub use lan::LanHost;
pub use lan::LanHostSource;
pub use lan::LanMap;
pub use lan::LanPort;
pub use link::TopologyLink;
pub use node::NetworkNode;
pub use node::NetworkNodeStatus;
