// SPDX-License-Identifier: MIT OR Apache-2.0

//! Graph assembly and export options.

use core::net::SocketAddr;
use std::collections::BTreeMap;
use std::sync::Arc;

use mikrotik_crawler::CrawlerStateSnapshot;
use mikrotik_crawler::TargetFailure;
use mikrotik_graphviz::graph::build_graph;
use mikrotik_graphviz::graph::model::NetworkGraph;
use mikrotik_graphviz::options::DotExportOptions;
use mikrotik_types::target::DeviceTarget;
use mikrotik_types::topology::InferredDevice;
use mikrotik_types::topology::NetworkNode;
use mikrotik_types::topology::NetworkNodeStatus;

use super::Args;

/// Build a graph from continuous crawler state and failed target markers.
pub(super) fn graph_from_state(state: CrawlerStateSnapshot) -> NetworkGraph {
    let names = failure_names_from_state(&state);
    let snapshots = state.snapshots.into_values().map(Arc::unwrap_or_clone);
    let mut graph = build_graph(snapshots, []);
    add_failed_targets_to_graph(&mut graph, &state.failures, &names);
    graph
}

/// Add current failed crawler targets as inferred graph nodes.
pub(super) fn add_failed_targets_to_graph(
    graph: &mut NetworkGraph,
    failures: &BTreeMap<SocketAddr, TargetFailure>,
    names: &BTreeMap<String, String>,
) {
    for (address, failure) in failures {
        if graph
            .node_key_for_target_address(&address.ip().to_string())
            .or_else(|| graph.node_key_for_target_address(&address.to_string()))
            .is_some()
        {
            continue;
        }
        graph.nodes.push(NetworkNode {
            key: address.to_string().into(),
            status: NetworkNodeStatus::Inferred,
            role: None,
            target_address: None,
            management_addresses: Vec::new(),
            snapshot: None,
            inferred: Some(InferredDevice {
                management_address: Some(address.ip()),
                identity: names
                    .get(&address.to_string())
                    .cloned()
                    .or_else(|| Some(address.ip().to_string())),
                board: None,
                platform: None,
                version: None,
                mac_address: None,
                failure: Some(failure.inferred()),
            }),
        });
    }
}

/// Return best-effort inferred names for failed targets.
pub(super) fn failure_names_from_state(state: &CrawlerStateSnapshot) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    for snapshot in state.snapshots.values() {
        for neighbor in &snapshot.ip.neighbors.data {
            let Some(address) = neighbor.management_address() else {
                continue;
            };
            let Some(identity) = neighbor.identity.as_ref().filter(|identity| !identity.is_empty()) else {
                continue;
            };
            names.entry(address.to_string()).or_insert_with(|| identity.clone());
            names
                .entry(SocketAddr::new(address, snapshot.target_address.port()).to_string())
                .or_insert_with(|| identity.clone());
        }
    }
    names
}

/// Build graph export options for a finished run.
pub(super) fn dot_export_options(graph: &NetworkGraph, seeds: &[DeviceTarget], args: &Args) -> DotExportOptions {
    let seed_nodes = seeds
        .iter()
        .filter_map(|seed| graph.node_key_for_target_address(&seed.address.ip().to_string()))
        .map(|key| key.as_str().to_owned())
        .collect::<Vec<_>>();
    DotExportOptions {
        root_node: seed_nodes.first().cloned(),
        seed_nodes: seed_nodes.clone(),
        owned_bgp_nodes: seed_nodes,
        link_filter: args.link_filter,
        hide_link_tables: !args.show_link_tables,
        ..DotExportOptions::for_layout(args.layout)
    }
}
