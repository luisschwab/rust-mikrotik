// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/routing/stats` menu family.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/routing/stats/process/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingStatsProcess {
    /// Retired reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub retired: Option<u64>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID for this row.
    pub row_id: Option<RouterOsId>,
    /// Internal `RouterOS` row ID.
    pub id: Option<String>,
    /// Process identifier.
    pub pid: Option<String>,
    /// Routing process runtime identifier.
    pub rpid: Option<String>,
    /// Private memory blocks used by this process.
    pub private_mem_blocks: Option<String>,
    /// Shared memory blocks used by this process.
    pub shared_mem_blocks: Option<String>,
    /// Proportional set size reported by `RouterOS`.
    pub pss: Option<String>,
    /// Resident set size reported by `RouterOS`.
    pub rss: Option<String>,
    /// Virtual memory size reported by `RouterOS`.
    pub vms: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Kernel time consumed by the routing process.
    pub kernel_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// User-space time consumed by the routing process.
    pub process_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Current busy time for the routing process.
    pub cur_busy: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum busy time observed for the routing process.
    pub max_busy: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Current routing calculation time.
    pub cur_calc: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum routing calculation time.
    pub max_calc: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::comma_list")]
    /// Tasks currently associated with the routing process.
    pub tasks: Vec<String>,
    /// Pending outbound routing RPC work.
    pub out_rpc_queue: Option<String>,
}

/// Response row from `/routing/stats/memory/print`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingStatsMemory {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this routing stats memory.
    pub name: Option<String>,
    /// Routing process identifier.
    pub procid: Option<String>,
    /// Size of each object tracked by the memory pool.
    pub object_size: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of objects tracked by the memory pool.
    pub objects: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Cells available per memory pool page.
    pub page_cell_count: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Unused space left in memory pool pages.
    pub page_slack: Option<f64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of pages allocated by the memory pool.
    pub pages: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Unused bytes in the memory pool.
    pub unused: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Unused objects in the memory pool.
    pub unused_objects: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Used bytes in the memory pool.
    pub used: Option<u64>,
}

/// Response row from `/routing/stats/origin/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingStatsOrigin {
    /// Owner reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub owner: Option<u32>,
    /// Owner dead reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub owner_dead: Option<bool>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this routing stats origin.
    pub name: Option<String>,
    /// Process identifier.
    pub pid: Option<String>,
    /// Number of routes associated with the origin.
    pub route_count: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Routing instance identifier.
    pub instance_id: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Routing publisher index.
    pub publisher_idx: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Route type associated with the origin.
    pub route_type: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Total number of routes associated with the origin.
    pub total_route_count: Option<u64>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the routing origin has been abandoned.
    pub abandoned: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Number of route attribute merge operations.
    pub attrs_merge: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Number of route attribute update operations.
    pub attrs_updated: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the routing origin is being held.
    pub hold: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the routing origin is stopping.
    pub stopping: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the routing origin is synthetic.
    pub synthetic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this routing origin is terminal.
    pub terminal: Option<bool>,
}

/// Response row from `/routing/stats/step/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingStatsStep {
    /// Scheduler time reported for this routing step.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub sched: Option<RouterOsDuration>,

    /// Routing process identifier, either a numeric ID or `main`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub procid: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Routing worker context for this step.
    pub context: Option<String>,
    /// Name of this routing stats step.
    pub name: Option<String>,
    /// Process identifier.
    pub pid: Option<String>,
    /// Current state of the routing worker step.
    pub state: Option<String>,
    /// Routing targets processed by this step.
    pub targets: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Current runtime spent in this routing step.
    pub cur_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum runtime observed for this routing step.
    pub max_time: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Execution order for this routing step.
    pub order: Option<i32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of times this routing step has run.
    pub runs: Option<u64>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    pub running: Option<bool>,
}
