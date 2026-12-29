// SPDX-License-Identifier: MIT OR Apache-2.0

//! Crawl a `RouterOS` topology and export run artifacts.

mod graph;
use core::num::NonZeroUsize;

use graph::dot_export_options;
use graph::graph_from_state;

mod artifacts;
use artifacts::ArtifactPaths;
use artifacts::default_outdir;
use artifacts::print_failures;
use artifacts::print_run_summary;
use artifacts::update_latest_run_symlink;
use artifacts::write_crawl_artifacts;

mod args;
use core::time::Duration;
use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;

use args::Args;
use args::RunKind;
use args::RunMode;
use args::effective_seed_targets;
use args::static_resolver;
use mikrotik_client::Protocol;
use mikrotik_client::TlsPolicy;
use mikrotik_client::TrustedCas;
use mikrotik_crawler::CrawlConfig;
use mikrotik_crawler::Crawler;
use mikrotik_crawler::CrawlerService;
use mikrotik_crawler::CrawlerServiceConfig;
use mikrotik_crawler::DEFAULT_WORKER_STACK_SIZE;
use mikrotik_crawler::RouterOsApiConnector;
use mikrotik_crawler::SnapshotClientConnector;
use mikrotik_crawler::resolver::DirectTargetResolver;
use mikrotik_crawler::resolver::TargetResolver;
use mikrotik_graphviz::graph::model::NetworkGraph;
#[cfg(feature = "qemu")]
use mikrotik_qemu_runner::Scenario;
#[cfg(feature = "qemu")]
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::target::DeviceTarget;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::writer::MakeWriterExt;

/// Default recursive crawl depth for one-shot runs.
const DEFAULT_MAX_DEPTH: usize = 2;
/// Default maximum collected device count for one-shot runs.
const DEFAULT_MAX_DEVICES: usize = 1_000;
/// Default maximum concurrent snapshot jobs.
const DEFAULT_MAX_CONCURRENCY: NonZeroUsize = NonZeroUsize::new(16).unwrap();
/// Default live artifact run root.
const DEFAULT_LIVE_RUNS_DIR: &str = "mikrotik-crawler/src/bin/runs/live";
/// Default QEMU runner scenario artifact run root.
const DEFAULT_SCENARIO_RUNS_DIR: &str = "mikrotik-crawler/src/bin/runs/scenario";
/// Default tracing directive for the crawler CLI.
const DEFAULT_LOG_FILTER: &str = "mikrotik_crawler=info";
/// Stable symlink name for the latest run under a run root.
const LATEST_RUN_SYMLINK: &str = "latest";
/// CLI entrypoint.
fn main() -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(DEFAULT_WORKER_STACK_SIZE)
        .build()?
        .block_on(run(argh::from_env()))
}

/// Run a crawl and export artifacts from parsed CLI arguments.
async fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let factory: Arc<dyn SnapshotClientConnector> = Arc::new(connector(&args)?);
    let run_dir = args
        .outdir
        .clone()
        .unwrap_or_else(|| default_outdir(args.effective_run_kind()));
    fs::create_dir_all(&run_dir)?;
    let _log_guard = init_tracing(&run_dir);
    #[cfg(feature = "qemu")]
    let scenario = maybe_spawn_scenario(&args).await?;
    #[cfg(feature = "qemu")]
    let scenario_targets = scenario.as_ref().map(Scenario::targets);
    #[cfg(not(feature = "qemu"))]
    let scenario_targets = if args.scenario.is_some() {
        return Err("--scenario requires the qemu feature".into());
    } else {
        None
    };

    let seeds = effective_seed_targets(&args, scenario_targets)?;
    let graph = match args.mode {
        RunMode::OneShot => run_one_shot(&args, seeds.clone(), factory).await?,
        RunMode::Continuous => run_continuous(&args, seeds.clone(), factory).await?,
    };

    let export_options = dot_export_options(&graph, &seeds, &args);
    let paths = ArtifactPaths::new(&run_dir);
    write_crawl_artifacts(&graph, &export_options, &paths, args.png, args.png_dpi.as_deref())?;
    let latest_path = update_latest_run_symlink(&run_dir)?;
    print_run_summary(&graph, &paths, &latest_path);
    Ok(())
}

/// Spawn a QEMU runner scenario when requested.
#[cfg(feature = "qemu")]
async fn maybe_spawn_scenario(args: &Args) -> Result<Option<Scenario>, Box<dyn Error>> {
    let Some(scenario_path) = &args.scenario else {
        return Ok(None);
    };
    let scenario_conf = ScenarioConfig::read(scenario_path)?;
    let timeout = Duration::from_secs(args.scenario_ready_timeout_seconds);
    eprintln!("starting QEMU runner scenario from {}", scenario_path.display());
    let scenario = tokio::time::timeout(timeout, Scenario::spawn(&scenario_conf))
        .await
        .map_err(|error| format!("QEMU runner scenario did not become ready within {timeout:?}: {error}"))??;
    Ok(Some(scenario))
}

/// Apply the same explicit transport policy to both crawl modes.
fn connector(args: &Args) -> Result<RouterOsApiConnector, Box<dyn Error>> {
    if args.ca_cert_only && args.ca_cert.is_none() {
        return Err("--ca-cert-only requires --ca-cert <path>".into());
    }
    if args.ca_cert.is_some() && args.insecure_tls {
        return Err("--ca-cert cannot be combined with --insecure-tls".into());
    }
    if args.protocol == Protocol::Api && (args.ca_cert.is_some() || args.insecure_tls || args.allow_plaintext_fallback)
    {
        return Err("--ca-cert, --insecure-tls and --allow-plaintext-fallback require --protocol api-ssl".into());
    }
    let policy = if let Some(path) = &args.ca_cert {
        let bytes = fs::read(path).map_err(|error| format!("cannot read --ca-cert {}: {error}", path.display()))?;
        // DER certificates start with the ASN.1 SEQUENCE tag, regardless of the file extension.
        let cas = if bytes.first() == Some(&0x30) {
            TrustedCas::from_der(&bytes)
        } else {
            TrustedCas::from_pem(&bytes)
        }
        .map_err(|error| format!("invalid --ca-cert {}: {error}", path.display()))?;
        if args.ca_cert_only {
            TlsPolicy::VerifyOnly(cas)
        } else {
            TlsPolicy::VerifyWith(cas)
        }
    } else if args.insecure_tls {
        TlsPolicy::Insecure
    } else {
        TlsPolicy::Verify
    };
    let mut connector = RouterOsApiConnector::new(args.protocol)
        .with_tls_policy(policy)
        .with_connect_timeout(Duration::from_secs(args.connect_timeout_seconds))
        .with_command_timeout(Duration::from_secs(args.command_timeout_seconds));
    if args.allow_plaintext_fallback {
        connector = connector.with_api_fallback();
    }
    Ok(connector)
}

/// Run one recursive crawl to completion.
async fn run_one_shot(
    args: &Args,
    seeds: Vec<DeviceTarget>,
    factory: Arc<dyn SnapshotClientConnector>,
) -> Result<NetworkGraph, Box<dyn Error>> {
    let mut crawler = Crawler::new(factory).with_config(CrawlConfig {
        max_depth: args.max_depth,
        max_devices: args.max_devices,
        max_concurrency: args.max_concurrency,
        connect_retries: args.connect_retries,
        address_family: args.address_family,
    });
    if let Some(mappings) = &args.mappings {
        crawler = crawler.with_target_resolver(Arc::new(static_resolver(mappings)?));
    }

    let report = crawler.crawl_many(seeds).await?;
    print_failures(&report);
    Ok(report.graph)
}

/// Start the long-running crawler and export current state after Ctrl-C.
async fn run_continuous(
    args: &Args,
    seeds: Vec<DeviceTarget>,
    factory: Arc<dyn SnapshotClientConnector>,
) -> Result<NetworkGraph, Box<dyn Error>> {
    let config = CrawlerServiceConfig {
        seeds,
        snapshot_concurrency: args.max_concurrency,
        discovery_interval: Duration::from_secs(args.discovery_interval_seconds),
        snapshot_interval: Duration::from_secs(args.snapshot_interval_seconds),
        connect_timeout: Duration::from_secs(args.connect_timeout_seconds),
        command_timeout: Duration::from_secs(args.command_timeout_seconds),
        address_family: args.address_family,
        protocol: args.protocol,
    };
    let target_resolver: Arc<dyn TargetResolver> = if let Some(mappings) = &args.mappings {
        Arc::new(static_resolver(mappings)?)
    } else {
        Arc::new(DirectTargetResolver)
    };
    let mut service = CrawlerService::start_with_parts(config, factory, target_resolver)?;
    let handle = service.handle();

    eprintln!("crawler running; press Ctrl-C to stop and export artifacts");
    tokio::select! {
        result = tokio::signal::ctrl_c() => result?,
        result = service.completed() => result?,
    }
    eprintln!("stopping crawler and exporting current state");

    service.shutdown().await;
    let state = handle.state().await;
    drop(service);
    drop(handle);
    Ok(graph_from_state(state))
}

/// Initialize CLI logging to stderr and the run directory.
fn init_tracing(outdir: &Path) -> tracing_appender::non_blocking::WorkerGuard {
    let file_appender = tracing_appender::rolling::never(outdir, "crawl.log");
    let (file_writer, guard) = tracing_appender::non_blocking(file_appender);
    let filter = EnvFilter::new(DEFAULT_LOG_FILTER);
    if let Err(error) = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(file_writer.and(io::stderr))
        .try_init()
    {
        eprintln!("failed to initialize crawler logging: {error}");
    }
    guard
}

#[cfg(test)]
mod tests;
