// SPDX-License-Identifier: MIT OR Apache-2.0

//! Ordered semantic bands rendered by the DOT engine.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use mikrotik_types::device::TopologyNodeKey;
use mikrotik_types::network_layer::NetworkLayer;

use super::escape::push_dot_escaped;
use super::model::NetworkGraph;
use crate::classification::LayerAssignment;

/// Maximum devices in a band row before wrapping to keep labels readable.
const DEVICES_PER_ROW: usize = 14;

/// Pin semantic bands to ordered rows; real links never alter band membership.
pub(super) fn push_bands(
    dot: &mut String,
    graph: &NetworkGraph,
    assignments: &BTreeMap<TopologyNodeKey, LayerAssignment>,
    visible: &BTreeSet<TopologyNodeKey>,
) {
    dot.push_str("  graph [newrank=true, rankdir=TB, ranksep=0.8, nodesep=0.5];\n  edge [constraint=false];\n");
    let mut previous: Option<String> = None;
    let mut ordering = String::new();

    let bands = super::placement::order_nodes(graph, assignments, visible, DEVICES_PER_ROW);
    for (index, keys) in bands.iter().enumerate() {
        let label = NetworkLayer::ALL
            .get(index)
            .map_or("Collection failures", |layer| layer.label());
        dot.push_str(&format!("  subgraph cluster_layer_{index} {{\n    graph [label=\"{}\", labelloc=t, labeljust=l, fontsize=24, style=filled, fillcolor=\"#f0f4f8\", color=\"#b8c6d4\", margin=24];\n", label));
        // A shared-width header reserves symmetric room for internal edge routing.
        let header = format!("__band_header_{index}");
        dot.push_str(&format!(
            "    \"{header}\" [shape=box, fixedsize=true, width=47.4444, height=0.01, label=\"\", style=invis];\n"
        ));
        if let Some(before) = &previous {
            push_ordering(&mut ordering, before, &header, 10000);
        }
        previous = Some(header);
        let rows = keys.len().div_ceil(DEVICES_PER_ROW).max(1);
        for row in 0..rows {
            let anchor = format!("__band_{index}_{row}");
            let row_keys = keys
                .iter()
                .skip(row * DEVICES_PER_ROW)
                .take(DEVICES_PER_ROW)
                .collect::<Vec<_>>();
            let padding = (DEVICES_PER_ROW - row_keys.len()) / 2;
            let mut slots = Vec::new();
            dot.push_str("    { rank=same;\n");
            for column in 0..DEVICES_PER_ROW {
                let key = column.checked_sub(padding).and_then(|offset| row_keys.get(offset));
                let name = key.map_or_else(|| format!("{anchor}_{column}"), |key| key.as_str().to_owned());
                dot.push_str("      \"");
                push_dot_escaped(dot, &name);
                if key.is_none() {
                    dot.push_str(
                        "\" [shape=box, fixedsize=true, width=2.2222, height=0.01, label=\"\", style=invis];\n",
                    );
                } else {
                    dot.push_str("\";\n");
                }
                slots.push(name);
            }
            let center = format!("{anchor}_center");
            dot.push_str(&format!(
                "      \"{center}\" [shape=point, width=0, height=0, label=\"\", style=invis];\n"
            ));
            slots.insert(DEVICES_PER_ROW / 2, center.clone());
            for pair in slots.windows(2) {
                push_ordering(dot, &pair[0], &pair[1], 100);
            }
            dot.push_str("    }\n");
            if let Some(before) = &previous {
                push_ordering(&mut ordering, before, &center, 10000);
            }
            previous = Some(center);
        }
        dot.push_str("  }\n");
    }
    dot.push_str(&ordering);
}

/// Keep the invisible grid aligned without affecting visible link styling.
fn push_ordering(dot: &mut String, before: &str, after: &str, weight: u32) {
    dot.push_str("    \"");
    push_dot_escaped(dot, before);
    dot.push_str("\" -> \"");
    push_dot_escaped(dot, after);
    dot.push_str(&format!("\" [style=invis, constraint=true, weight={weight}];\n"));
}
