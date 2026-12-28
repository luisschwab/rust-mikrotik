// SPDX-License-Identifier: MIT OR Apache-2.0

//! Typed radial tree layout.

use core::f64::consts::PI;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;

use mikrotik_types::abstractions::LinkKind;
use mikrotik_types::device::TopologyNodeKey;

use super::super::edge::GraphvizEdge;
use super::super::model::NetworkGraph;
use crate::constants::GRAPHVIZ_TYPED_RADIAL_CHILD_COLUMN_SPACING;
use crate::constants::GRAPHVIZ_TYPED_RADIAL_CHILD_ROW_OFFSET;
use crate::constants::GRAPHVIZ_TYPED_RADIAL_CHILD_ROW_SPACING;
use crate::constants::GRAPHVIZ_TYPED_RADIAL_MIN_ANGLE;
use crate::constants::GRAPHVIZ_TYPED_RADIAL_RING_DISTANCE;

/// Return fixed polar coordinates for a typed radial topology map.
pub(in crate::graph) fn typed_radial_positions(
    graph: &NetworkGraph,
    edges: &[GraphvizEdge],
    visible_nodes: &BTreeSet<TopologyNodeKey>,
    root_node: Option<&str>,
) -> BTreeMap<TopologyNodeKey, (f64, f64)> {
    let root = root_node
        .and_then(|root| visible_nodes.iter().find(|node| node.as_str() == root).cloned())
        .or_else(|| {
            graph
                .nodes
                .iter()
                .find(|node| visible_nodes.contains(&node.key))
                .map(|node| node.key.clone())
        });
    let Some(root) = root else {
        return BTreeMap::new();
    };

    let typed_nodes = typed_radial_tree(edges, visible_nodes, &root);
    let mut root_sectors = BTreeMap::<LinkKind, Vec<TopologyNodeKey>>::new();
    let mut children = BTreeMap::<TopologyNodeKey, Vec<TopologyNodeKey>>::new();
    let mut positions = BTreeMap::new();
    positions.insert(root.clone(), (0.0, 0.0));

    for node in visible_nodes {
        if *node == root {
            continue;
        }
        let placement = typed_nodes
            .get(node)
            .cloned()
            .unwrap_or_else(|| fallback_typed_radial_placement(node, edges, &typed_nodes));
        if placement.parent.as_ref() == Some(&root) {
            root_sectors.entry(placement.link_kind).or_default().push(node.clone());
        } else if let Some(parent) = placement.parent {
            children.entry(parent).or_default().push(node.clone());
        } else {
            root_sectors.entry(placement.link_kind).or_default().push(node.clone());
        }
    }

    let mut queue = VecDeque::new();
    for (link_kind, mut nodes) in root_sectors {
        nodes.sort();
        let (sector_start, sector_end) = typed_radial_sector(link_kind);
        let angles = typed_radial_angles(sector_start, sector_end, nodes.len());
        for (node, angle) in nodes.into_iter().zip(angles) {
            let depth = typed_nodes.get(&node).map_or(1, |placement| placement.depth.max(1));
            let radius = usize_to_f64(depth) * GRAPHVIZ_TYPED_RADIAL_RING_DISTANCE;
            positions.insert(node.clone(), (radius * angle.cos(), radius * angle.sin()));
            queue.push_back((node, angle));
        }
    }

    while let Some((parent, parent_angle)) = queue.pop_front() {
        let Some(mut parent_children) = children.remove(&parent) else {
            continue;
        };
        parent_children.sort();
        let parent_position = positions.get(&parent).copied().unwrap_or((
            GRAPHVIZ_TYPED_RADIAL_RING_DISTANCE * parent_angle.cos(),
            GRAPHVIZ_TYPED_RADIAL_RING_DISTANCE * parent_angle.sin(),
        ));
        let offsets = typed_radial_child_offsets(parent_children.len());
        for (node, (tangent_offset, outward_offset)) in parent_children.into_iter().zip(offsets) {
            let position = typed_radial_child_position(parent_position, parent_angle, tangent_offset, outward_offset);
            positions.insert(node.clone(), position);
            queue.push_back((node, parent_angle));
        }
    }

    positions
}

/// One typed-radial BFS placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TypedRadialPlacement {
    /// BFS depth from the root.
    pub(super) depth: usize,
    /// Link kind that reached this node.
    pub(super) link_kind: LinkKind,
    /// Parent node in the BFS tree.
    parent: Option<TopologyNodeKey>,
}

/// Return BFS tree placement data for nodes reachable from the root.
pub(super) fn typed_radial_tree(
    edges: &[GraphvizEdge],
    visible_nodes: &BTreeSet<TopologyNodeKey>,
    root: &TopologyNodeKey,
) -> BTreeMap<TopologyNodeKey, TypedRadialPlacement> {
    let mut adjacency = BTreeMap::<TopologyNodeKey, Vec<(TopologyNodeKey, LinkKind)>>::new();
    for edge in edges {
        if !visible_nodes.contains(&edge.local_node) || !visible_nodes.contains(&edge.remote_node) {
            continue;
        }
        adjacency
            .entry(edge.local_node.clone())
            .or_default()
            .push((edge.remote_node.clone(), edge.link_kind));
        adjacency
            .entry(edge.remote_node.clone())
            .or_default()
            .push((edge.local_node.clone(), edge.link_kind));
    }
    for neighbors in adjacency.values_mut() {
        neighbors.sort();
    }

    let mut placements = BTreeMap::new();
    let mut queue = VecDeque::from([(root.clone(), 0_usize, LinkKind::Unknown, None)]);
    while let Some((node, depth, link_kind, parent)) = queue.pop_front() {
        if placements.contains_key(&node) {
            continue;
        }
        placements.insert(
            node.clone(),
            TypedRadialPlacement {
                depth,
                link_kind,
                parent,
            },
        );
        let Some(neighbors) = adjacency.get(&node) else {
            continue;
        };
        for (neighbor, neighbor_link_kind) in neighbors {
            if !placements.contains_key(neighbor) {
                queue.push_back((neighbor.clone(), depth + 1, *neighbor_link_kind, Some(node.clone())));
            }
        }
    }
    placements
}

/// Return a fallback placement for disconnected visible nodes.
pub(super) fn fallback_typed_radial_placement(
    node: &TopologyNodeKey,
    edges: &[GraphvizEdge],
    placements: &BTreeMap<TopologyNodeKey, TypedRadialPlacement>,
) -> TypedRadialPlacement {
    let max_depth = placements.values().map(|placement| placement.depth).max().unwrap_or(0);
    let link_kind = edges
        .iter()
        .find(|edge| edge.local_node == *node || edge.remote_node == *node)
        .map_or(LinkKind::Unknown, |edge| edge.link_kind);
    TypedRadialPlacement {
        depth: max_depth + 1,
        link_kind,
        parent: None,
    }
}

/// Return one angular sector for a link kind.
pub(super) fn typed_radial_sector(link_kind: LinkKind) -> (f64, f64) {
    match link_kind {
        LinkKind::Bgp => (PI * 0.58, PI * 0.95),
        LinkKind::Route => (PI * 0.96, PI * 1.04),
        LinkKind::Internal => (PI * 0.08, PI * 0.45),
        LinkKind::Customer => (PI * 1.05, PI * 1.45),
        LinkKind::Wireless => (PI * 1.46, PI * 1.54),
        LinkKind::Management | LinkKind::Fallback => (PI * 1.55, PI * 1.92),
        LinkKind::Unknown => (PI * 1.93, PI * 2.07),
    }
}

/// Convert a layout count to `f64` after bounding it to the exact integer range used by this renderer.
pub(super) fn usize_to_f64(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

/// Return the ceiling of the square root of a positive integer.
pub(super) fn integer_sqrt_ceil(value: usize) -> usize {
    let mut root = 1usize;
    while root.saturating_mul(root) < value {
        root += 1;
    }
    root
}

/// Return evenly-spaced angles inside one sector.
pub(super) fn typed_radial_angles(start: f64, end: f64, count: usize) -> Vec<f64> {
    if count == 0 {
        return Vec::new();
    }
    if count == 1 {
        return vec![(start + end) / 2.0];
    }
    let span = (end - start)
        .abs()
        .max(GRAPHVIZ_TYPED_RADIAL_MIN_ANGLE * usize_to_f64(count));
    let center = (start + end) / 2.0;
    let adjusted_start = center - span / 2.0;
    let step = span / usize_to_f64(count + 1);
    (0..count)
        .map(|index| adjusted_start + step * usize_to_f64(index + 1))
        .collect()
}

/// Return local child offsets clustered beyond one parent.
pub(super) fn typed_radial_child_offsets(count: usize) -> Vec<(f64, f64)> {
    if count == 0 {
        return Vec::new();
    }
    if count == 1 {
        return vec![(0.0, GRAPHVIZ_TYPED_RADIAL_CHILD_ROW_OFFSET)];
    }
    let columns = integer_sqrt_ceil(count).max(2);
    (0..count)
        .map(|index| {
            let row = index / columns;
            let column = index % columns;
            let row_len = (count - row * columns).min(columns);
            let tangent_offset = (usize_to_f64(column) - usize_to_f64(row_len.saturating_sub(1)) / 2.0)
                * GRAPHVIZ_TYPED_RADIAL_CHILD_COLUMN_SPACING;
            let outward_offset =
                GRAPHVIZ_TYPED_RADIAL_CHILD_ROW_OFFSET + usize_to_f64(row) * GRAPHVIZ_TYPED_RADIAL_CHILD_ROW_SPACING;
            (tangent_offset, outward_offset)
        })
        .collect()
}

/// Return one child position from local tangent/outward offsets.
pub(super) fn typed_radial_child_position(
    parent_position: (f64, f64),
    parent_angle: f64,
    tangent_offset: f64,
    outward_offset: f64,
) -> (f64, f64) {
    let outward = (parent_angle.cos(), parent_angle.sin());
    let tangent = (-parent_angle.sin(), parent_angle.cos());
    (
        parent_position.0 + outward.0 * outward_offset + tangent.0 * tangent_offset,
        parent_position.1 + outward.1 * outward_offset + tangent.1 * tangent_offset,
    )
}
