// SPDX-License-Identifier: MIT OR Apache-2.0

//! Network nodes and their observed status.

use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::net::SocketAddr;

use serde::Deserialize;
use serde::Serialize;

use super::InferredDevice;
use crate::device::DeviceRole;
use crate::device::RouterOsSnapshot;
use crate::device::TopologyNodeKey;

/// One graph node representing a `RouterOS` device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkNode {
    /// Stable node identifier.
    pub key: TopologyNodeKey,
    /// Whether this node was successfully collected or inferred from neighbor evidence.
    pub status: NetworkNodeStatus,
    /// Inventory role used to style and arrange a collected node.
    pub role: Option<DeviceRole>,
    /// Address used to collect this node, when collected.
    pub target_address: Option<SocketAddr>,
    /// Addresses that identify this node in discovery evidence.
    pub management_addresses: Vec<IpAddr>,
    /// Collected device snapshot, when this node was reachable.
    pub snapshot: Option<RouterOsSnapshot>,
    /// Neighbor evidence used for inferred-only nodes.
    pub inferred: Option<InferredDevice>,
}

impl NetworkNode {
    /// Return a display label for graph rendering.
    #[must_use]
    pub fn label(&self) -> String {
        self.snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.system.identity.name.clone())
            .or_else(|| self.inferred.as_ref().and_then(|inferred| inferred.identity.clone()))
            .unwrap_or_else(|| self.key.to_string())
    }

    /// Return a concise Graphviz label with router identity and serial number.
    #[must_use]
    pub fn graphviz_label(&self) -> String {
        let Some(snapshot) = &self.snapshot else {
            return self.label();
        };

        snapshot
            .system
            .routerboard
            .serial_number
            .as_ref()
            .map_or_else(|| self.label(), |serial| format!("{}\n{serial}", self.label()))
    }

    /// Return the collected device role.
    #[must_use]
    pub fn role(&self) -> Option<DeviceRole> {
        self.role
    }
}

/// Graph node collection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkNodeStatus {
    /// Node was collected through the `RouterOS` API.
    Collected,
    /// Node was inferred from another device's neighbor table.
    Inferred,
}
