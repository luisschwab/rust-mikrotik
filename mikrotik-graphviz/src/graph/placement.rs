// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deterministic local optimization of the semantic grid.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_types::device::TopologyNodeKey;
use mikrotik_types::network_layer::NetworkLayer;

use super::model::NetworkGraph;
use crate::classification::LayerAssignment;

/// Number of bounded improvement sweeps, keeping rendering work predictable.
const SWEEPS: usize = 4;

/// Grid coordinates measured in approximate node spacings.
#[derive(Clone, Copy)]
struct Point {
    /// Horizontal column.
    x: f64,
    /// Vertical position, including inter-band spacing.
    y: f64,
}

/// Order devices using all reliable links, including links that skip layers.
/// Only improving swaps are accepted; stable keys break ties reproducibly.
pub(super) fn order_nodes(
    graph: &NetworkGraph,
    assignments: &BTreeMap<TopologyNodeKey, LayerAssignment>,
    visible: &BTreeSet<TopologyNodeKey>,
    columns: usize,
) -> Vec<Vec<TopologyNodeKey>> {
    let keys = visible.iter().cloned().collect::<Vec<_>>();
    let indices = keys.iter().enumerate().map(|(i, k)| (k, i)).collect::<BTreeMap<_, _>>();
    let edges = graph
        .edges
        .iter()
        .filter(|e| !e.is_fallback() && !e.is_management())
        .filter_map(|e| {
            let a = *indices.get(&e.local_node)?;
            let b = *indices.get(&e.remote_node)?;
            (a != b).then_some((a.min(b), a.max(b)))
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut incident = vec![Vec::new(); keys.len()];
    for (i, &(a, b)) in edges.iter().enumerate() {
        incident[a].push(i);
        incident[b].push(i);
    }
    let failed_keys = graph
        .nodes
        .iter()
        .filter(|node| node.inferred.as_ref().and_then(|evidence| evidence.failure).is_some())
        .map(|node| &node.key)
        .collect::<BTreeSet<_>>();
    let mut bands = NetworkLayer::ALL
        .iter()
        .map(|layer| {
            keys.iter()
                .enumerate()
                .filter(|(_, key)| assignments[*key].layer == *layer && !failed_keys.contains(key))
                .map(|(i, _)| i)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let failed = keys
        .iter()
        .enumerate()
        .filter(|(_, key)| failed_keys.contains(key))
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    if !failed.is_empty() {
        bands.push(failed);
    }
    let mut points = vec![Point { x: 0.0, y: 0.0 }; keys.len()];
    let mut top = 0.0;
    for band in &bands {
        for (slot, &node) in band.iter().enumerate() {
            let row = slot / columns;
            let count = (band.len() - row * columns).min(columns);
            points[node] = Point {
                x: coordinate(slot % columns + (columns - count) / 2),
                y: top + coordinate(row) * 0.6,
            };
        }
        top += coordinate(band.len().div_ceil(columns).max(1)) * 0.6 + 1.0;
    }
    for _ in 0..SWEEPS {
        let mut improved = false;
        for band in &mut bands {
            for a in 0..band.len() {
                for b in a + 1..band.len() {
                    let left = band[a];
                    let right = band[b];
                    if incident[left].is_empty() && incident[right].is_empty() {
                        continue;
                    }
                    let affected = incident[left]
                        .iter()
                        .chain(&incident[right])
                        .copied()
                        .collect::<BTreeSet<_>>();
                    let before = cost(&points, &edges, &affected);
                    points.swap(left, right);
                    let after = cost(&points, &edges, &affected);
                    if after + 0.000_001 < before {
                        band.swap(a, b);
                        improved = true;
                    } else {
                        points.swap(left, right);
                    }
                }
            }
        }
        if !improved {
            break;
        }
    }
    bands
        .into_iter()
        .map(|band| band.into_iter().map(|i| keys[i].clone()).collect())
        .collect()
}

/// Score only links affected by a swap, counting each crossing once.
fn cost(points: &[Point], edges: &[(usize, usize)], affected: &BTreeSet<usize>) -> f64 {
    let mut total = 0.0;
    for &i in affected {
        let (a, b) = edges[i];
        let p = points[a];
        let q = points[b];
        total += (p.x - q.x).powi(2) + (p.y - q.y).powi(2);
        for (j, &(c, d)) in edges.iter().enumerate() {
            if i == j || (affected.contains(&j) && j < i) || a == c || a == d || b == c || b == d {
                continue;
            }
            if crosses(p, q, points[c], points[d]) {
                total += 24.0;
            }
        }
    }
    total
}

/// Proper segment intersection; touching endpoints and collinear links do not count.
fn crosses(a: Point, b: Point, c: Point, d: Point) -> bool {
    let side = |p: Point, q: Point, r: Point| (q.x - p.x) * (r.y - p.y) - (q.y - p.y) * (r.x - p.x);
    side(a, b, c) * side(a, b, d) < -0.000_001 && side(c, d, a) * side(c, d, b) < -0.000_001
}

/// Saturate impractically large grids while avoiding lossy integer casts.
fn coordinate(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}
