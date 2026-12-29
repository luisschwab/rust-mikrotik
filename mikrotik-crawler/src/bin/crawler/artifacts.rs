// SPDX-License-Identifier: MIT OR Apache-2.0

//! Artifact rendering and run directory management.

use std::error::Error;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::symlink;
#[cfg(windows)]
use std::os::windows::fs::symlink_dir;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use mikrotik_crawler::CrawlReport;
use mikrotik_graphviz::graph::model::NetworkGraph;
use mikrotik_graphviz::options::DotExportOptions;
use mikrotik_graphviz::options::GraphvizFormat;
use mikrotik_graphviz::options::GraphvizRenderOptions;
use mikrotik_graphviz::render::render_graphviz_artifact;
use mikrotik_graphviz::render::write_graphviz_interactive_html;
use mikrotik_types::topology::NetworkNodeStatus;
use time::OffsetDateTime;

use super::DEFAULT_LIVE_RUNS_DIR;
use super::DEFAULT_SCENARIO_RUNS_DIR;
use super::LATEST_RUN_SYMLINK;
use super::RunKind;

/// Artifact paths produced by one crawl run.
#[derive(Debug, Clone)]
pub(super) struct ArtifactPaths {
    /// Primary DOT output.
    pub(super) dot: PathBuf,
    /// Primary SVG output.
    pub(super) svg: PathBuf,
    /// Primary PNG output.
    pub(super) png: PathBuf,
    /// Interactive HTML output.
    pub(super) interactive_html: PathBuf,
}

impl ArtifactPaths {
    /// Build all artifact paths under one output directory.
    pub(super) fn new(outdir: &Path) -> Self {
        Self {
            dot: outdir.join("topology.dot"),
            svg: outdir.join("topology.svg"),
            png: outdir.join("topology.png"),
            interactive_html: outdir.join("topology.interactive.html"),
        }
    }
}

/// Write DOT, SVG, interactive HTML, and optional PNG artifacts for one graph.
pub(super) fn write_crawl_artifacts(
    graph: &NetworkGraph,
    export_options: &DotExportOptions,
    paths: &ArtifactPaths,
    png: bool,
    png_dpi: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    fs::write(&paths.dot, graph.to_graphviz_dot_with_options(export_options))?;
    render_graphviz_outputs(paths, png, png_dpi)?;
    Ok(())
}

/// Render Graphviz-derived SVG, interactive HTML, and optional PNG artifacts.
pub(super) fn render_graphviz_outputs(
    paths: &ArtifactPaths,
    png: bool,
    png_dpi: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    if !has_graphviz_dot() {
        return Err("Graphviz 'dot' executable is required to export interactive HTML".into());
    }
    let mut render_options = GraphvizRenderOptions::default();
    if let Some(png_dpi) = png_dpi {
        png_dpi.clone_into(&mut render_options.png_dpi);
    }
    render_graphviz_artifact(GraphvizFormat::Svg, &paths.dot, &paths.svg, &render_options)?;
    write_graphviz_interactive_html(&paths.svg, &paths.interactive_html)?;
    if png {
        render_graphviz_artifact(GraphvizFormat::Png, &paths.dot, &paths.png, &render_options)?;
    }
    Ok(())
}

/// Return whether the Graphviz `dot` command is available.
pub(super) fn has_graphviz_dot() -> bool {
    Command::new("dot")
        .arg("-V")
        .output()
        .is_ok_and(|output| output.status.success())
}

/// Print a concise run summary.
pub(super) fn print_run_summary(graph: &NetworkGraph, paths: &ArtifactPaths, latest_path: &Path) {
    let collected = graph
        .nodes
        .iter()
        .filter(|node| matches!(node.status, NetworkNodeStatus::Collected))
        .count();
    let inferred = graph.nodes.len().saturating_sub(collected);

    println!("nodes={} collected={collected} inferred={inferred}", graph.nodes.len());
    println!("edges={}", graph.edges.len());
    println!("dot={}", paths.dot.display());
    println!("svg={}", paths.svg.display());
    println!("interactive_html={}", paths.interactive_html.display());
    if paths.png.exists() {
        println!("png={}", paths.png.display());
    }
    println!("latest={}", latest_path.display());
}

/// Print failed one-shot crawl targets.
pub(super) fn print_failures(report: &CrawlReport) {
    for failure in &report.failed_targets {
        println!("failure {} {}", failure.address, failure.failure.message);
    }
}

/// Return the default timestamped output directory.
pub(super) fn default_outdir(run_kind: RunKind) -> PathBuf {
    let root = match run_kind {
        RunKind::Live => DEFAULT_LIVE_RUNS_DIR,
        RunKind::Scenario => DEFAULT_SCENARIO_RUNS_DIR,
    };
    PathBuf::from(root).join(local_timestamp())
}

/// Return a UTC timestamp in run-directory format.
pub(super) fn local_timestamp() -> String {
    let now = OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// Update a sibling `latest` symlink so it points at one completed run directory.
pub(super) fn update_latest_run_symlink(run_dir: impl AsRef<Path>) -> io::Result<PathBuf> {
    let run_dir = run_dir.as_ref();
    let parent = run_dir.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "run directory must have a parent for the latest symlink",
        )
    })?;
    let link_path = parent.join(LATEST_RUN_SYMLINK);
    replace_symlink(&link_path, &run_dir.canonicalize()?)?;
    Ok(link_path)
}

/// Replace one symlink path with a link to `target`.
pub(super) fn replace_symlink(link_path: &Path, target: &Path) -> io::Result<()> {
    match fs::symlink_metadata(link_path) {
        Ok(metadata) if metadata.file_type().is_symlink() || metadata.is_file() => {
            fs::remove_file(link_path)?;
        }
        Ok(metadata) if metadata.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is a directory", link_path.display()),
            ));
        }
        Ok(_) => {
            fs::remove_file(link_path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    create_dir_symlink(target, link_path)
}

/// Create a directory symlink.
#[cfg(unix)]
pub(super) fn create_dir_symlink(target: &Path, link_path: &Path) -> io::Result<()> {
    symlink(target, link_path)
}

/// Create a directory symlink.
#[cfg(windows)]
pub(super) fn create_dir_symlink(target: &Path, link_path: &Path) -> io::Result<()> {
    symlink_dir(target, link_path)
}
