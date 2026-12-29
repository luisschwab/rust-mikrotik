// SPDX-License-Identifier: MIT OR Apache-2.0

//! Queue trees, simple queues and interface scheduling.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::queue::QueueInterface;
use crate::api::queue::QueueTree;
use crate::api::queue::QueueType;
use crate::api::queue::SimpleQueue;

/// Endpoint snapshots collected from the `/queue` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QueueSnapshot {
    /// `/queue/tree/print` rows.
    #[serde(default)]
    pub queue_trees: EndpointSnapshot<Vec<QueueTree>>,
    /// `/queue/simple/print` rows.
    #[serde(default)]
    pub simple_queues: EndpointSnapshot<Vec<SimpleQueue>>,
    /// `/queue/interface/print` rows.
    pub queue_interfaces: EndpointSnapshot<Vec<QueueInterface>>,
    /// `/queue/type/print` rows.
    pub queue_types: EndpointSnapshot<Vec<QueueType>>,
}
