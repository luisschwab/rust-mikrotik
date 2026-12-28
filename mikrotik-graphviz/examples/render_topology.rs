// SPDX-License-Identifier: MIT OR Apache-2.0

//! Render a frozen topology export without SQLite, network access, or a fleet process.

use core::mem;
use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use mikrotik_graphviz::Layout;
use mikrotik_graphviz::classification::LayerOverrides;
use mikrotik_graphviz::classification::classify_layers;
use mikrotik_graphviz::options::DotExportOptions;
use mikrotik_graphviz::options::LinkFilter;
use mikrotik_graphviz::options::TopologyPresentation;
use mikrotik_graphviz::replay::TopologyReplay;
use serde::Deserialize;
use serde_json::json;

/// Explicit offline rendering configuration, with paths relative to this file.
#[derive(Debug, Deserialize)]
struct Config {
    /// Frozen topology input.
    input: PathBuf,
    /// Destination for both presentations and diagnostic artifacts.
    output: PathBuf,
    /// Explicit stable-identity assignments.
    #[serde(default)]
    layers: LayerOverrides,
}

fn main() -> Result<(), Box<dyn Error>> {
    let config_path = PathBuf::from(env::args().nth(1).ok_or("usage: render_topology CONFIG.toml")?);
    let config: Config = toml::from_str(&fs::read_to_string(&config_path)?)?;
    let directory = config_path.parent().ok_or("config path has no parent")?;
    let mut replay: TopologyReplay = serde_json::from_slice(&fs::read(directory.join(config.input))?)?;
    let devices = replay.devices.len();
    let failures = replay.failures.len();
    let seeds = mem::take(&mut replay.seeds);
    let graph = replay.into_graph();
    let output = directory.join(config.output);
    fs::create_dir_all(&output)?;
    let version = Command::new("dot").arg("-V").output()?;
    if !version.status.success() {
        return Err("dot -V failed".into());
    }
    let mut options = DotExportOptions {
        link_filter: LinkFilter::Routing,
        hide_link_tables: true,
        node_url_prefix: Some("/devices/".to_owned()),
        layer_overrides: config.layers,
        seed_nodes: seeds
            .iter()
            .filter_map(|a| graph.node_key_for_target_address(a).map(ToString::to_string))
            .collect(),
        ..DotExportOptions::for_layout(Layout::Sfdp)
    };
    let assignments = classify_layers(&graph, &options.layer_overrides);
    fs::write(
        output.join("classification.json"),
        serde_json::to_vec_pretty(&assignments)?,
    )?;
    fs::write(output.join("graph.json"), serde_json::to_vec(&graph)?)?;
    let mut counts = BTreeMap::new();
    for assignment in assignments.values() {
        *counts.entry(assignment.layer.to_string()).or_insert(0_usize) += 1;
    }
    for (name, presentation) in [
        ("current", TopologyPresentation::Current),
        ("layered", TopologyPresentation::Layered),
    ] {
        options.presentation = presentation;
        let dot = output.join(format!("{name}.dot"));
        fs::write(&dot, graph.to_graphviz_dot_with_options(&options))?;
        for format in ["svg", "png", "json"] {
            let result = Command::new("dot")
                .arg(format!("-T{format}"))
                .arg("-Gdpi=48")
                .arg(&dot)
                .arg("-o")
                .arg(output.join(format!("{name}.{format}")))
                .output()?;
            fs::write(output.join(format!("{name}.{format}.stderr")), &result.stderr)?;
            if !result.status.success() {
                return Err(format!("{name} {format} rendering failed: {}", result.status).into());
            }
        }
    }
    let report = json!({"devices":devices,"failures":failures,"nodes":graph.nodes.len(),"links":graph.edges.len(),"layers":counts,"graphviz":String::from_utf8_lossy(&version.stderr)});
    fs::write(output.join("report.json"), serde_json::to_vec_pretty(&report)?)?;
    println!("{report}");
    Ok(())
}
