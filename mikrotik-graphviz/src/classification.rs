// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic semantic classification with explicit operator overrides.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;

use mikrotik_types::device::DeviceRole;
use mikrotik_types::device::TopologyNodeKey;
use mikrotik_types::network_layer::NetworkLayer;
use serde::Deserialize;
use serde::Serialize;

use crate::graph::model::NetworkGraph;

/// Operator assignments keyed by stable graph identity, never by display name.
pub type LayerOverrides = BTreeMap<TopologyNodeKey, NetworkLayer>;

/// Strength and provenance of a semantic placement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentSource {
    /// Explicit operator assignment.
    Override,
    /// Existing inventory role.
    Inventory,
    /// Structural inference; requires operator review.
    Inferred,
}

/// Explainable placement of one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerAssignment {
    /// Chosen band.
    pub layer: NetworkLayer,
    /// Assignment origin.
    pub source: AssignmentSource,
    /// Human-readable evidence or uncertainty.
    pub reason: String,
}

impl LayerAssignment {
    /// Whether this placement should be marked as uncertain in the diagram.
    #[must_use]
    pub const fn uncertain(&self) -> bool {
        matches!(self.source, AssignmentSource::Inferred)
    }
}

/// Classify every node without changing nodes or links.
///
/// External BGP placeholders are tentative upstreams. BGP on a collected device
/// alone never makes it an edge. Synthetic fallback links do not imply hierarchy.
#[must_use]
pub fn classify_layers(graph: &NetworkGraph, overrides: &LayerOverrides) -> BTreeMap<TopologyNodeKey, LayerAssignment> {
    let keys = graph.nodes.iter().map(|n| n.key.clone()).collect::<BTreeSet<_>>();
    let mut neighbors: BTreeMap<_, BTreeSet<_>> = keys.iter().map(|k| (k.clone(), BTreeSet::new())).collect();
    for edge in &graph.edges {
        if edge.is_fallback() || edge.is_management() || edge.local_node == edge.remote_node {
            continue;
        }
        if keys.contains(&edge.local_node) && keys.contains(&edge.remote_node) {
            neighbors
                .entry(edge.local_node.clone())
                .or_default()
                .insert(edge.remote_node.clone());
            neighbors
                .entry(edge.remote_node.clone())
                .or_default()
                .insert(edge.local_node.clone());
        }
    }
    let mut result = initial_assignments(graph, overrides);
    let upstreams = result
        .iter()
        .filter(|(_, a)| a.layer == NetworkLayer::Upstream)
        .map(|(k, _)| k.clone())
        .collect::<Vec<_>>();
    for upstream in upstreams {
        for neighbor in &neighbors[&upstream] {
            result.entry(neighbor.clone()).or_insert_with(|| LayerAssignment {
                layer: NetworkLayer::Edge,
                source: AssignmentSource::Inferred,
                reason: "Adjacent to an upstream candidate".to_owned(),
            });
        }
    }
    let mut depths = BTreeMap::new();
    let mut queue = VecDeque::new();
    for (key, assignment) in &result {
        if assignment.layer == NetworkLayer::Edge {
            depths.insert(key.clone(), 0_usize);
            queue.push_back(key.clone());
        }
    }
    while let Some(key) = queue.pop_front() {
        let next = depths[&key] + 1;
        for neighbor in &neighbors[&key] {
            if result.get(neighbor).is_some_and(|a| a.layer == NetworkLayer::Upstream) {
                continue;
            }
            if !depths.contains_key(neighbor) {
                depths.insert(neighbor.clone(), next);
                queue.push_back(neighbor.clone());
            }
        }
    }
    for key in keys {
        result.entry(key.clone()).or_insert_with(|| {
            let (layer, reason) = if let Some(depth) = depths.get(&key) {
                let downstream = neighbors[&key]
                    .iter()
                    .filter(|k| depths.get(*k).is_some_and(|d| d > depth))
                    .collect::<Vec<_>>();
                if downstream.is_empty() {
                    (
                        NetworkLayer::FinalCustomer,
                        "No farther downstream neighbor; tentative customer",
                    )
                } else if downstream.iter().all(|k| {
                    neighbors[*k]
                        .iter()
                        .all(|other| depths.get(other).is_none_or(|d| *d <= depths[*k]))
                }) {
                    (NetworkLayer::Access, "Downstream neighbors are terminal devices")
                } else {
                    (
                        NetworkLayer::Aggregation,
                        "Connects edge-anchored downstream infrastructure",
                    )
                }
            } else {
                (
                    NetworkLayer::Access,
                    "No edge-anchored path; fallback placement requires review",
                )
            };
            LayerAssignment {
                layer,
                source: AssignmentSource::Inferred,
                reason: reason.to_owned(),
            }
        });
    }
    refine_radio_assignments(graph, &mut result);
    result
}

/// Apply operator assignments and inventory evidence before structural inference.
fn initial_assignments(graph: &NetworkGraph, overrides: &LayerOverrides) -> BTreeMap<TopologyNodeKey, LayerAssignment> {
    let mut result = BTreeMap::new();
    for node in &graph.nodes {
        let assignment = if let Some(layer) = overrides.get(&node.key) {
            Some((*layer, AssignmentSource::Override, "Operator override"))
        } else if node.snapshot.is_none() && node.key.as_str().starts_with("bgp:") {
            Some((
                NetworkLayer::Upstream,
                AssignmentSource::Inferred,
                "External BGP placeholder; transit relationship unconfirmed",
            ))
        } else {
            match node.role() {
                Some(DeviceRole::CustomerRouter) => Some((
                    NetworkLayer::FinalCustomer,
                    AssignmentSource::Inventory,
                    "Customer inventory role",
                )),
                Some(DeviceRole::CoreRouter) => Some((
                    NetworkLayer::Aggregation,
                    AssignmentSource::Inventory,
                    "Core inventory role",
                )),
                _ => None,
            }
        };
        if let Some((layer, source, reason)) = assignment {
            result.insert(
                node.key.clone(),
                LayerAssignment {
                    layer,
                    source,
                    reason: reason.to_owned(),
                },
            );
        }
    }
    result
}

/// Refine terminal-radio guesses using registration evidence without overriding
/// operator choices, inventory roles, or structurally identified infrastructure.
/// `RouterOS` `ap` describes the registered remote peer, not the local radio.
fn refine_radio_assignments(graph: &NetworkGraph, assignments: &mut BTreeMap<TopologyNodeKey, LayerAssignment>) {
    for node in &graph.nodes {
        if node.role() != Some(DeviceRole::Radio) {
            continue;
        }
        let Some(snapshot) = &node.snapshot else { continue };
        let registrations = &snapshot.interface.wireless_registrations;
        if registrations.error.is_some() {
            continue;
        }
        let serves_stations = registrations.data.iter().any(|row| row.ap == Some(false));
        let uses_ap = registrations.data.iter().any(|row| row.ap == Some(true));
        let Some(assignment) = assignments.get_mut(&node.key) else {
            continue;
        };
        if assignment.source != AssignmentSource::Inferred || assignment.layer != NetworkLayer::FinalCustomer {
            continue;
        }
        if serves_stations {
            assignment.layer = NetworkLayer::Access;
            "Radio registers station peers; tentative ISP distribution or relay radio"
                .clone_into(&mut assignment.reason);
        } else if uses_ap {
            "Station radio with no farther downstream infrastructure; tentative customer CPE"
                .clone_into(&mut assignment.reason);
        }
    }
}
