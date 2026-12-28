// SPDX-License-Identifier: MIT OR Apache-2.0

//! CLI options and target parsing.

use core::net::IpAddr;
use core::net::SocketAddr;
use core::num::NonZeroU64;
use core::num::NonZeroUsize;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_client::Protocol;
use mikrotik_crawler::AddressFamily;
use mikrotik_crawler::DEFAULT_COMMAND_TIMEOUT;
use mikrotik_crawler::DEFAULT_CONNECT_RETRIES;
use mikrotik_crawler::DEFAULT_CONNECT_TIMEOUT;
use mikrotik_crawler::resolver::StaticTargetResolver;
use mikrotik_graphviz::Layout;
use mikrotik_graphviz::options::LinkFilter;
use mikrotik_types::target::Credentials;
use mikrotik_types::target::DeviceTarget;
use mikrotik_types::target::parse_device_socket_addr;

use super::DEFAULT_MAX_CONCURRENCY;
use super::DEFAULT_MAX_DEPTH;
use super::DEFAULT_MAX_DEVICES;

/// crawl a `RouterOS` topology and export Graphviz artifacts.
#[derive(FromArgs)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Each switch is an independent CLI flag parsed by argh"
)]
pub(super) struct Args {
    /// seed IP address with a port; repeat for multiple seeds.
    #[argh(option, from_str_fn(parse_target_address))]
    pub(super) seed: Vec<SocketAddr>,
    /// run mode: one-shot or continuous.
    #[argh(option, default = "RunMode::OneShot", from_str_fn(parse_run_mode))]
    pub(super) mode: RunMode,
    /// run folder family: live or scenario.
    #[argh(option, default = "RunKind::Live", from_str_fn(parse_run_kind))]
    pub(super) run_kind: RunKind,
    /// QEMU runner scenario TOML to spawn before crawling.
    #[argh(option)]
    pub(super) scenario: Option<PathBuf>,
    /// seconds to wait for a spawned QEMU runner scenario to become API-ready.
    #[argh(option, default = "900", from_str_fn(parse_seconds))]
    #[cfg_attr(
        not(feature = "qemu"),
        allow(dead_code, reason = "Keep the CLI grammar identical in network-only builds")
    )]
    pub(super) scenario_ready_timeout_seconds: u64,
    /// preferred routerOS API protocol: api or api-ssl.
    #[argh(option, default = "Protocol::ApiSsl", from_str_fn(parse_protocol))]
    pub(super) protocol: Protocol,
    /// additional trusted CA file (PEM bundle or DER certificate) for API-SSL
    #[argh(option)]
    pub(super) ca_cert: Option<PathBuf>,
    /// trust only the CAs in --ca-cert, excluding Mozilla's public roots
    #[argh(switch)]
    pub(super) ca_cert_only: bool,
    /// skip TLS server verification on isolated lab networks
    #[argh(switch)]
    pub(super) insecure_tls: bool,
    /// permit plaintext login if the TLS port refuses the connection
    #[argh(switch)]
    pub(super) allow_plaintext_fallback: bool,
    /// routerOS API username.
    #[argh(option)]
    pub(super) user: String,
    /// routerOS API password.
    #[argh(option, default = "String::new()")]
    pub(super) password: String,
    /// artifact output directory.
    #[argh(option)]
    pub(super) outdir: Option<PathBuf>,
    /// static discovered-address to target-address mappings.
    #[argh(option, short = 'm')]
    pub(super) mappings: Option<String>,
    /// maximum recursive discovery depth for one-shot mode.
    #[argh(option, default = "DEFAULT_MAX_DEPTH")]
    pub(super) max_depth: usize,
    /// maximum collected devices for one-shot mode.
    #[argh(option, default = "DEFAULT_MAX_DEVICES")]
    pub(super) max_devices: usize,
    /// maximum concurrent device snapshot jobs.
    #[argh(option, default = "DEFAULT_MAX_CONCURRENCY")]
    pub(super) max_concurrency: NonZeroUsize,
    /// seconds allowed for one connection attempt.
    #[argh(option, default = "DEFAULT_CONNECT_TIMEOUT.as_secs()", from_str_fn(parse_seconds))]
    pub(super) connect_timeout_seconds: u64,
    /// seconds allowed for one `RouterOS` print command.
    #[argh(option, default = "DEFAULT_COMMAND_TIMEOUT.as_secs()", from_str_fn(parse_seconds))]
    pub(super) command_timeout_seconds: u64,
    /// extra one-shot attempts for transient network failures.
    #[argh(option, default = "DEFAULT_CONNECT_RETRIES")]
    pub(super) connect_retries: usize,
    /// seconds between continuous-mode discovery passes.
    #[argh(option, default = "30", from_str_fn(parse_seconds))]
    pub(super) discovery_interval_seconds: u64,
    /// seconds between continuous-mode snapshot passes.
    #[argh(option, default = "60", from_str_fn(parse_seconds))]
    pub(super) snapshot_interval_seconds: u64,
    /// address family for recursively discovered neighbor targets.
    #[argh(option, default = "AddressFamily::Ipv4", from_str_fn(parse_address_family))]
    pub(super) address_family: AddressFamily,
    /// link filter for rendered artifacts.
    #[argh(option, default = "LinkFilter::Routing", from_str_fn(parse_link_filter))]
    pub(super) link_filter: LinkFilter,
    /// show visible link detail tables.
    #[argh(switch)]
    pub(super) show_link_tables: bool,
    /// graphviz layout engine.
    #[argh(option, default = "Layout::Sfdp", from_str_fn(parse_layout))]
    pub(super) layout: Layout,
    /// override PNG DPI.
    #[argh(option)]
    pub(super) png_dpi: Option<String>,
    /// render raster PNG artifacts.
    #[argh(switch)]
    pub(super) png: bool,
}

impl Args {
    /// Return the effective output run family.
    pub(super) const fn effective_run_kind(&self) -> RunKind {
        if self.scenario.is_some() {
            RunKind::Scenario
        } else {
            self.run_kind
        }
    }
}

/// Crawler execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RunMode {
    /// Crawl once and export after the recursive crawl completes.
    OneShot,
    /// Keep crawling until Ctrl-C, then export current state.
    Continuous,
}

/// Output run directory family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RunKind {
    /// Live network run.
    Live,
    /// QEMU runner scenario run.
    Scenario,
}

/// Build seed targets from parsed addresses.
pub(super) fn build_targets(
    seed_addresses: &[SocketAddr],
    credentials: &Credentials,
) -> Result<Vec<DeviceTarget>, String> {
    if seed_addresses.is_empty() {
        return Err("at least one --seed is required".to_owned());
    }
    Ok(seed_addresses
        .iter()
        .copied()
        .map(|address| DeviceTarget {
            address,
            credentials: credentials.clone(),
        })
        .collect())
}

/// Return explicit CLI seeds or targets returned by a spawned QEMU runner scenario.
pub(super) fn effective_seed_targets(
    args: &Args,
    scenario: Option<Vec<DeviceTarget>>,
) -> Result<Vec<DeviceTarget>, String> {
    if !args.seed.is_empty() {
        return build_targets(&args.seed, &build_credentials(args)?);
    }
    let Some(targets) = scenario else {
        return Err("at least one --seed is required".to_owned());
    };
    if targets.is_empty() {
        return Err("spawned QEMU runner scenario did not expose any API targets".to_owned());
    }
    Ok(targets)
}

/// Reject zero durations before creating output directories or starting a guest.
fn parse_seconds(value: &str) -> Result<u64, String> {
    value
        .parse::<NonZeroU64>()
        .map(NonZeroU64::get)
        .map_err(|error| error.to_string())
}

/// Parse a run mode.
pub(super) fn parse_run_mode(value: &str) -> Result<RunMode, String> {
    match value {
        "one-shot" | "oneshot" | "once" => Ok(RunMode::OneShot),
        "continuous" | "watch" | "service" => Ok(RunMode::Continuous),
        _ => Err("--mode must be one-shot or continuous".to_owned()),
    }
}

/// Parse a run directory family.
pub(super) fn parse_run_kind(value: &str) -> Result<RunKind, String> {
    match value {
        "live" => Ok(RunKind::Live),
        "scenario" => Ok(RunKind::Scenario),
        _ => Err("--run-kind must be live or scenario".to_owned()),
    }
}

/// Parse a protocol accepted by the crawler.
pub(super) fn parse_protocol(value: &str) -> Result<Protocol, String> {
    match value {
        "api" => Ok(Protocol::Api),
        "api-ssl" => Ok(Protocol::ApiSsl),
        _ => Err("--protocol must be api or api-ssl".to_owned()),
    }
}

/// Parse an address-family filter.
pub(super) fn parse_address_family(value: &str) -> Result<AddressFamily, String> {
    match value {
        "any" => Ok(AddressFamily::Any),
        "ipv4" => Ok(AddressFamily::Ipv4),
        "ipv6" => Ok(AddressFamily::Ipv6),
        _ => Err("--address-family must be any, ipv4, or ipv6".to_owned()),
    }
}

/// Parse a link filter argument.
pub(super) fn parse_link_filter(value: &str) -> Result<LinkFilter, String> {
    match value {
        "all" => Ok(LinkFilter::All),
        "routing" => Ok(LinkFilter::Routing),
        "physical" => Ok(LinkFilter::PhysicalOnly),
        "bgp" => Ok(LinkFilter::BgpOnly),
        _ => Err("--link-filter must be all, routing, physical, or bgp".to_owned()),
    }
}

/// Parse a Graphviz layout argument.
pub(super) fn parse_layout(value: &str) -> Result<Layout, String> {
    match value {
        "twopi" | "radial" => Ok(Layout::Radial),
        "typed-radial" | "sector-radial" | "sectors" => Ok(Layout::TypedRadial),
        "sfdp" | "force" | "force-directed" => Ok(Layout::Sfdp),
        "recursive-radial" | "recursive" | "tree-radial" => Ok(Layout::RecursiveRadial),
        "dot" | "layered" => Ok(Layout::Layered),
        _ => Err(
            "--layout must be sfdp/force, twopi/radial, typed-radial/sectors, recursive-radial, or dot/layered"
                .to_owned(),
        ),
    }
}

/// Build credentials from CLI flags.
pub(super) fn build_credentials(args: &Args) -> Result<Credentials, String> {
    if args.user.is_empty() {
        return Err("--user must not be empty".to_owned());
    }
    Ok(Credentials {
        username: args.user.clone(),
        password: Some(args.password.clone()),
    })
}

/// Parse a connectable target address with an explicit port.
pub(super) fn parse_target_address(value: &str) -> Result<SocketAddr, String> {
    value
        .parse()
        .map_err(|error| format!("target address must be an IP socket address: {error}"))
}

/// Parse static resolver mappings.
pub(super) fn static_resolver(mappings: &str) -> Result<StaticTargetResolver, String> {
    let mut resolver = StaticTargetResolver::new();
    for mapping in mappings.split(',').filter(|mapping| !mapping.trim().is_empty()) {
        let (discovered, target) = mapping
            .split_once('=')
            .ok_or_else(|| "mapping must be discovered-ip=target-address".to_owned())?;
        let discovered = discovered
            .trim()
            .parse::<IpAddr>()
            .map_err(|error| format!("discovered address is invalid: {error}"))?;
        let target =
            parse_device_socket_addr(target).map_err(|error| format!("invalid mapping for {discovered}: {error}"))?;
        resolver = resolver.with_target(discovered, target);
    }
    Ok(resolver)
}
