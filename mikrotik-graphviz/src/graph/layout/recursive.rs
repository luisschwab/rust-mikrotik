// SPDX-License-Identifier: MIT OR Apache-2.0

//! Recursive radial placement by section.

use core::f64::consts::PI;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;

use mikrotik_types::abstractions::LinkKind;
use mikrotik_types::device::TopologyNodeKey;

use super::super::GRAPHVIZ_RANK_CORE_OSPF;
use super::super::GRAPHVIZ_RANK_CUSTOMER;
use super::super::GRAPHVIZ_RANK_EDGE_BORDER;
use super::super::GRAPHVIZ_RANK_OWNED_BGP;
use super::super::GRAPHVIZ_RANK_UPSTREAM;
use super::super::edge::GraphvizEdge;
use super::super::graphviz_node_has_bgp_state;
use super::super::graphviz_rank;
use super::super::model::NetworkGraph;
use super::typed_radial_angles;
use super::usize_to_f64;
use crate::constants::GRAPHVIZ_RECURSIVE_RADIAL_CHILD_SPAN;
use crate::constants::GRAPHVIZ_RECURSIVE_RADIAL_DISCONNECTED_OFFSET;
use crate::constants::GRAPHVIZ_RECURSIVE_RADIAL_DISCONNECTED_SPACING;
use crate::constants::GRAPHVIZ_RECURSIVE_RADIAL_MAX_ROW_CHILDREN;
use crate::constants::GRAPHVIZ_RECURSIVE_RADIAL_RADIUS;
use crate::constants::GRAPHVIZ_RECURSIVE_RADIAL_ROOT_END;
use crate::constants::GRAPHVIZ_RECURSIVE_RADIAL_ROOT_START;
use crate::constants::GRAPHVIZ_RECURSIVE_RADIAL_ROW_GAP;
use crate::constants::GRAPHVIZ_SECTION_BORDER_Y;
use crate::constants::GRAPHVIZ_SECTION_CORE_Y;
use crate::constants::GRAPHVIZ_SECTION_CUSTOMER_Y;
use crate::constants::GRAPHVIZ_SECTION_DEEP_DOWNSTREAM_GAP;
use crate::constants::GRAPHVIZ_SECTION_NODE_SPACING;
use crate::constants::GRAPHVIZ_SECTION_OWNED_BGP_Y;
use crate::constants::GRAPHVIZ_SECTION_ROW_GAP;
use crate::constants::GRAPHVIZ_SECTION_ROW_WIDTH;
use crate::constants::GRAPHVIZ_SECTION_UNKNOWN_Y;
use crate::constants::GRAPHVIZ_SECTION_UPSTREAM_Y;
use crate::options::DotExportOptions;

/// Return fixed coordinates for a recursive radial hierarchy.
pub(in crate::graph) fn recursive_radial_positions(
    graph: &NetworkGraph,
    edges: &[GraphvizEdge],
    visible_nodes: &BTreeSet<TopologyNodeKey>,
    options: &DotExportOptions,
) -> BTreeMap<TopologyNodeKey, (f64, f64)> {
    let root = options
        .root_node
        .as_deref()
        .and_then(|root| visible_nodes.iter().find(|node| node.as_str() == root).cloned())
        .or_else(|| visible_nodes.iter().next().cloned());
    let Some(root) = root else {
        return BTreeMap::new();
    };

    let mut positions = BTreeMap::from([(root.clone(), (0.0, 0.0))]);
    let owned_bgp = recursive_owned_bgp_nodes(graph, visible_nodes, options);
    let external_bgp = visible_nodes
        .iter()
        .filter(|node| node.as_str().starts_with("bgp:"))
        .cloned()
        .collect::<Vec<_>>();

    recursive_place_arc_rows(
        &mut positions,
        (0.0, 0.0),
        PI * 0.16,
        PI * 0.84,
        GRAPHVIZ_RECURSIVE_RADIAL_RADIUS,
        &owned_bgp,
    );
    recursive_place_arc_rows(
        &mut positions,
        (0.0, 0.0),
        PI * 0.10,
        PI * 0.90,
        GRAPHVIZ_RECURSIVE_RADIAL_RADIUS * 2.0,
        &external_bgp,
    );

    let adjacency = recursive_downstream_adjacency(edges, visible_nodes, options);
    let children = recursive_radial_children(&root, &adjacency);
    let mut queue = VecDeque::from([(root.clone(), PI * 1.5)]);
    while let Some((parent, parent_angle)) = queue.pop_front() {
        let Some(parent_children) = children.get(&parent) else {
            continue;
        };
        let Some(parent_position) = positions.get(&parent).copied() else {
            continue;
        };
        let (start, end) = if parent == root {
            (GRAPHVIZ_RECURSIVE_RADIAL_ROOT_START, GRAPHVIZ_RECURSIVE_RADIAL_ROOT_END)
        } else {
            (
                parent_angle - GRAPHVIZ_RECURSIVE_RADIAL_CHILD_SPAN / 2.0,
                parent_angle + GRAPHVIZ_RECURSIVE_RADIAL_CHILD_SPAN / 2.0,
            )
        };
        let child_angles = recursive_place_arc_rows(
            &mut positions,
            parent_position,
            start,
            end,
            GRAPHVIZ_RECURSIVE_RADIAL_RADIUS,
            parent_children,
        );
        for (child, child_angle) in parent_children.iter().cloned().zip(child_angles) {
            queue.push_back((child, child_angle));
        }
    }

    let mut disconnected = visible_nodes
        .iter()
        .filter(|node| !positions.contains_key(*node))
        .cloned()
        .collect::<Vec<_>>();
    disconnected.sort();
    recursive_place_disconnected_rows(&mut positions, &disconnected);
    recursive_apply_horizontal_sections(&mut positions, graph, visible_nodes, options);

    positions
}

/// Align recursive radial nodes into top-to-bottom semantic horizontal sections.
fn recursive_apply_horizontal_sections(
    positions: &mut BTreeMap<TopologyNodeKey, (f64, f64)>,
    graph: &NetworkGraph,
    visible_nodes: &BTreeSet<TopologyNodeKey>,
    options: &DotExportOptions,
) {
    let mut sections = BTreeMap::<u8, Vec<TopologyNodeKey>>::new();
    for node in visible_nodes {
        if positions.contains_key(node) {
            sections
                .entry(graphviz_rank(node, graph, options))
                .or_default()
                .push(node.clone());
        }
    }

    for (rank, nodes) in sections {
        recursive_place_section_rows(positions, rank, nodes);
    }
}

/// Place one semantic section as one or more horizontal rows while preserving topology-derived X positions.
fn recursive_place_section_rows(
    positions: &mut BTreeMap<TopologyNodeKey, (f64, f64)>,
    rank: u8,
    mut nodes: Vec<TopologyNodeKey>,
) {
    nodes.sort_by(|left, right| {
        let left_position = positions.get(left).copied().unwrap_or_default();
        let right_position = positions.get(right).copied().unwrap_or_default();
        left_position
            .0
            .total_cmp(&right_position.0)
            .then_with(|| left.as_str().cmp(right.as_str()))
    });

    let mut rows = Vec::<Vec<TopologyNodeKey>>::new();
    for node in nodes {
        let x = positions.get(&node).map_or(0.0, |position| position.0);
        let should_start_row = rows.last().is_some_and(|row| {
            let first_x = row
                .first()
                .and_then(|node| positions.get(node))
                .map_or(x, |position| position.0);
            (x - first_x).abs() > GRAPHVIZ_SECTION_ROW_WIDTH
        });
        if should_start_row || rows.is_empty() {
            rows.push(Vec::new());
        }
        if let Some(row) = rows.last_mut() {
            row.push(node);
        }
    }

    for (row_index, row) in rows.into_iter().enumerate() {
        let y = recursive_section_y(rank) - usize_to_f64(row_index) * GRAPHVIZ_SECTION_ROW_GAP;
        let xs = recursive_spaced_section_x_positions(positions, &row);
        for (node, x) in row.into_iter().zip(xs) {
            positions.insert(node, (x, y));
        }
    }
}

/// Return row X positions with at least the configured minimum spacing.
pub(super) fn recursive_spaced_section_x_positions(
    positions: &BTreeMap<TopologyNodeKey, (f64, f64)>,
    row: &[TopologyNodeKey],
) -> Vec<f64> {
    let mut xs = row
        .iter()
        .map(|node| positions.get(node).map_or(0.0, |position| position.0))
        .collect::<Vec<_>>();
    if xs.is_empty() {
        return xs;
    }

    let original_center = (xs[0] + xs[xs.len() - 1]) / 2.0;
    for index in 1..xs.len() {
        let minimum = xs[index - 1] + GRAPHVIZ_SECTION_NODE_SPACING;
        if xs[index] < minimum {
            xs[index] = minimum;
        }
    }
    let adjusted_center = (xs[0] + xs[xs.len() - 1]) / 2.0;
    let delta = original_center - adjusted_center;
    for x in &mut xs {
        *x += delta;
    }
    xs
}

/// Return the baseline Y coordinate for one semantic section.
pub(in crate::graph) fn recursive_section_y(rank: u8) -> f64 {
    match rank {
        GRAPHVIZ_RANK_UPSTREAM => GRAPHVIZ_SECTION_UPSTREAM_Y,
        GRAPHVIZ_RANK_OWNED_BGP => GRAPHVIZ_SECTION_OWNED_BGP_Y,
        GRAPHVIZ_RANK_EDGE_BORDER => GRAPHVIZ_SECTION_BORDER_Y,
        GRAPHVIZ_RANK_CORE_OSPF => GRAPHVIZ_SECTION_CORE_Y,
        GRAPHVIZ_RANK_CUSTOMER => GRAPHVIZ_SECTION_CUSTOMER_Y,
        _ => {
            if rank > GRAPHVIZ_RANK_CUSTOMER {
                GRAPHVIZ_SECTION_CUSTOMER_Y
                    - usize_to_f64(usize::from(rank - GRAPHVIZ_RANK_CUSTOMER)) * GRAPHVIZ_SECTION_DEEP_DOWNSTREAM_GAP
            } else {
                GRAPHVIZ_SECTION_UNKNOWN_Y
            }
        }
    }
}

/// Return owned BGP nodes from explicit seed context.
pub(super) fn recursive_owned_bgp_nodes(
    graph: &NetworkGraph,
    visible_nodes: &BTreeSet<TopologyNodeKey>,
    options: &DotExportOptions,
) -> Vec<TopologyNodeKey> {
    let mut nodes = options
        .owned_bgp_nodes
        .iter()
        .filter_map(|node| visible_nodes.iter().find(|candidate| candidate.as_str() == node))
        .filter(|node| graphviz_node_has_bgp_state(node, graph))
        .cloned()
        .collect::<Vec<_>>();
    nodes.sort();
    nodes
}

/// Return non-BGP adjacency used for downstream recursive radial placement.
pub(super) fn recursive_downstream_adjacency(
    edges: &[GraphvizEdge],
    visible_nodes: &BTreeSet<TopologyNodeKey>,
    options: &DotExportOptions,
) -> BTreeMap<TopologyNodeKey, Vec<TopologyNodeKey>> {
    let owned_bgp = options
        .owned_bgp_nodes
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut adjacency = BTreeMap::<TopologyNodeKey, Vec<TopologyNodeKey>>::new();
    for edge in edges {
        if edge.link_kind == LinkKind::Bgp
            || !visible_nodes.contains(&edge.local_node)
            || !visible_nodes.contains(&edge.remote_node)
            || edge.local_node.as_str().starts_with("bgp:")
            || edge.remote_node.as_str().starts_with("bgp:")
            || owned_bgp.contains(edge.local_node.as_str())
            || owned_bgp.contains(edge.remote_node.as_str())
        {
            continue;
        }
        adjacency
            .entry(edge.local_node.clone())
            .or_default()
            .push(edge.remote_node.clone());
        adjacency
            .entry(edge.remote_node.clone())
            .or_default()
            .push(edge.local_node.clone());
    }
    for neighbors in adjacency.values_mut() {
        neighbors.sort();
        neighbors.dedup();
    }
    adjacency
}

/// Return a BFS tree from recursive radial adjacency.
pub(super) fn recursive_radial_children(
    root: &TopologyNodeKey,
    adjacency: &BTreeMap<TopologyNodeKey, Vec<TopologyNodeKey>>,
) -> BTreeMap<TopologyNodeKey, Vec<TopologyNodeKey>> {
    let mut visited = BTreeSet::from([root.clone()]);
    let mut children = BTreeMap::<TopologyNodeKey, Vec<TopologyNodeKey>>::new();
    let mut queue = VecDeque::from([root.clone()]);
    while let Some(parent) = queue.pop_front() {
        let Some(neighbors) = adjacency.get(&parent) else {
            continue;
        };
        for neighbor in neighbors {
            if visited.insert(neighbor.clone()) {
                children.entry(parent.clone()).or_default().push(neighbor.clone());
                queue.push_back(neighbor.clone());
            }
        }
    }
    children
}

/// Place nodes over one or more arc rows and return the angle used for each node.
pub(super) fn recursive_place_arc_rows(
    positions: &mut BTreeMap<TopologyNodeKey, (f64, f64)>,
    parent_position: (f64, f64),
    start: f64,
    end: f64,
    first_radius: f64,
    nodes: &[TopologyNodeKey],
) -> Vec<f64> {
    let mut angles_by_node = Vec::with_capacity(nodes.len());
    for (row, chunk) in nodes.chunks(GRAPHVIZ_RECURSIVE_RADIAL_MAX_ROW_CHILDREN).enumerate() {
        let radius = first_radius + usize_to_f64(row) * GRAPHVIZ_RECURSIVE_RADIAL_ROW_GAP;
        let angles = typed_radial_angles(start, end, chunk.len());
        for (node, angle) in chunk.iter().cloned().zip(angles.iter().copied()) {
            positions.insert(
                node,
                (
                    parent_position.0 + radius * angle.cos(),
                    parent_position.1 + radius * angle.sin(),
                ),
            );
            angles_by_node.push(angle);
        }
    }
    angles_by_node
}

/// Place disconnected nodes in two stable rows below the recursive topology.
pub(super) fn recursive_place_disconnected_rows(
    positions: &mut BTreeMap<TopologyNodeKey, (f64, f64)>,
    nodes: &[TopologyNodeKey],
) {
    if nodes.is_empty() {
        return;
    }
    let row_len = nodes.len().div_ceil(2).max(1);
    for (index, node) in nodes.iter().cloned().enumerate() {
        let row = index / row_len;
        let column = index % row_len;
        let current_row_len = (nodes.len() - row * row_len).min(row_len);
        let x = (usize_to_f64(column) - usize_to_f64(current_row_len.saturating_sub(1)) / 2.0)
            * GRAPHVIZ_RECURSIVE_RADIAL_DISCONNECTED_SPACING;
        let y = -GRAPHVIZ_RECURSIVE_RADIAL_DISCONNECTED_OFFSET - usize_to_f64(row) * GRAPHVIZ_RECURSIVE_RADIAL_ROW_GAP;
        positions.insert(node, (x, y));
    }
}
