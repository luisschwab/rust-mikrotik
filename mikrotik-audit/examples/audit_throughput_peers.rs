// SPDX-License-Identifier: MIT OR Apache-2.0

//! Audit explicit owned throughput peers, optionally on every catalog release.

use core::str::FromStr;
use std::error::Error;
use std::io;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_audit::Result as AuditResult;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::checkpoint::Checkpoints;
use mikrotik_audit::schema_audit::execution::CatalogRun;
use mikrotik_audit::schema_audit::execution::FixtureKind;
use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_audit::schema_audit::peers::audit_bgp_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_dhcp_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_dhcpv6_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_diagnostic_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_dns_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_ethernet_counter_schema;
use mikrotik_audit::schema_audit::peers::audit_ipsec_controls_schema;
use mikrotik_audit::schema_audit::peers::audit_ipsec_metadata_schema;
use mikrotik_audit::schema_audit::peers::audit_ipsec_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_peer_batch_schema;
use mikrotik_audit::schema_audit::peers::audit_pppoe_discovery_schema;
use mikrotik_audit::schema_audit::peers::audit_pppoe_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_sniffer_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_throughput_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_traffic_peer_schema;
use mikrotik_audit::schema_audit::replay::enable_capture;
use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_qemu_runner::TrafficGenerationActivation;
use tracing::Level;

/// Exercise an explicitly configured pair of local CHRs.
#[derive(FromArgs)]
struct Args {
    /// checkpoint directory; defaults to the output path with .checkpoints extension
    #[argh(option)]
    checkpoint_dir: Option<PathBuf>,
    /// ignore prior completion while retaining historical attempts
    #[argh(switch)]
    fresh: bool,
    /// opt-in sanitized response JSONL destination
    #[argh(option)]
    capture: Option<PathBuf>,
    /// explicit throughput-peer scenario TOML
    #[argh(option)]
    manifest: PathBuf,
    /// write field-name-only evidence to this JSON file
    #[argh(option)]
    output: PathBuf,
    /// run locally on every catalog release
    #[argh(switch)]
    catalog: bool,
    /// override the two guest releases; repeat for a focused subset
    #[argh(option)]
    version: Vec<RouterOsVersion>,
    /// concurrent owned version pairs, bounded to 1..=2
    #[argh(option, default = "1")]
    jobs: usize,
    /// audit mode: reuse-safe, throughput, traffic-generator, diagnostics, bgp, dhcp, dhcpv6, pppoe, pppoe-scan,
    /// ipsec, ipsec-metadata, ipsec-controls, dns, ethernet-counters, or sniffer
    #[argh(option, default = "AuditMode::Throughput")]
    mode: AuditMode,
}

/// Mutually exclusive owned-peer fixture families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditMode {
    /// Discover only the owned access concentrator, retaining empty responses as failures.
    PppoeScan,
    /// Owned virtual Ethernet driver counter reset and recovery.
    EthernetCounters,
    /// Dynamic cache eviction and recovery against an owned DNS server.
    Dns,
    /// DHCP, `PPPoE`, DNS and diagnostics with verified cleanup on one pair.
    ReuseSafe,
    /// Established `IKEv2` peers, protected SAs, disconnect, and flush.
    Ipsec,
    /// Positively owned peer comments, setters, and resets.
    IpsecMetadata,
    /// Disconnect and flush independently of metadata.
    IpsecControls,
    /// Complete throughput stages and active bandwidth-server sessions.
    Throughput,
    /// Finite traffic generation and stopped statistics.
    TrafficGenerator,
    /// Successful MAC and ARP probes.
    Diagnostics,
    /// Established BGP sessions, learned routes, and runtime control operations.
    Bgp,
    /// Active DHCP bindings, received server options, and lease controls.
    Dhcp,
    /// Delegated `DHCPv6` prefixes, pools, routes, and binding controls.
    Dhcpv6,
    /// Fully connected `PPPoE` runtime rows and getters.
    Pppoe,
    /// Populated TCP capture views, scalar getters, saved files, and reset.
    Sniffer,
}
impl FromStr for AuditMode {
    type Err = &'static str;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        match wire {
            "ethernet-counters" => Ok(Self::EthernetCounters),
            "dns" => Ok(Self::Dns),
            "ipsec-controls" => Ok(Self::IpsecControls),
            "ipsec-metadata" => Ok(Self::IpsecMetadata),
            "ipsec" => Ok(Self::Ipsec),
            "reuse-safe" => Ok(Self::ReuseSafe),
            "throughput" => Ok(Self::Throughput),
            "traffic-generator" => Ok(Self::TrafficGenerator),
            "diagnostics" => Ok(Self::Diagnostics),
            "bgp" => Ok(Self::Bgp),
            "dhcp" => Ok(Self::Dhcp),
            "dhcpv6" => Ok(Self::Dhcpv6),
            "pppoe" => Ok(Self::Pppoe),
            "pppoe-scan" => Ok(Self::PppoeScan),
            "sniffer" => Ok(Self::Sniffer),
            _ => Err(
                "mode must be reuse-safe, throughput, traffic-generator, diagnostics, bgp, dhcp, dhcpv6, pppoe, pppoe-scan, ipsec, ipsec-metadata, ipsec-controls, dns, ethernet-counters, or sniffer",
            ),
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    validate_args(&args)?;
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    if let Some(path) = &args.capture {
        enable_capture(path.clone())?;
    }
    let fixture = format!("{:?}", args.mode);
    let checkpoints = Checkpoints::for_manifest(
        &args.output,
        &args.manifest,
        &fixture,
        args.checkpoint_dir.clone(),
        args.fresh,
    )?;
    let template = ScenarioConfig::read(&args.manifest)?;
    let mode = args.mode;
    let run = CatalogRun {
        template: &template,
        checkpoints: &checkpoints,
        fixture: &fixture,
        kind: FixtureKind::Peer,
        jobs: args.jobs,
        output: &args.output,
    };
    let report = run
        .run(args.catalog, &args.version, move |config, version| {
            audit(config, mode, version)
        })
        .await?;
    if !report.is_clean() {
        return Err(io::Error::other(report.format_problems()).into());
    }
    check_probe_gaps(&report)?;
    Ok(())
}

/// Check command and property gaps rather than treating a clean row report as completion.
fn check_probe_gaps(report: &SchemaAuditReport) -> io::Result<()> {
    let failed_probes = report
        .inventories
        .iter()
        .flat_map(|inventory| &inventory.commands)
        .filter(|entry| matches!(entry.exercise, CommandExercise::Failed(_)))
        .count();
    let property_gaps: usize = report
        .inventories
        .iter()
        .flat_map(|inventory| &inventory.commands)
        .map(|entry| entry.property_failures.len())
        .sum();
    let argument_gaps: usize = report
        .inventories
        .iter()
        .flat_map(|inventory| &inventory.commands)
        .map(|entry| entry.argument_failures.len())
        .sum();
    println!(
        "Peer schema audit has {} field observations; {failed_probes} command failures, {property_gaps} property gaps, {argument_gaps} argument gaps",
        report.observations.len()
    );
    if failed_probes > 0 || property_gaps > 0 || argument_gaps > 0 {
        return Err(io::Error::other(
            "peer command, property, or argument contracts remain unresolved",
        ));
    }
    Ok(())
}

/// Reject unbounded guest counts and ambiguous release selection before booting.
fn validate_args(args: &Args) -> io::Result<()> {
    if args.catalog && !args.version.is_empty() || args.jobs == 0 || args.jobs > 2 {
        return Err(io::Error::other(
            "use either --catalog or --version, with 1..=2 concurrent version pairs",
        ));
    }
    Ok(())
}

/// Each version owns its pair; mode-specific configuration never crosses worker boundaries.
async fn audit(
    mut config: ScenarioConfig,
    mode: AuditMode,
    version: RouterOsVersion,
) -> AuditResult<SchemaAuditReport> {
    match mode {
        AuditMode::EthernetCounters => audit_ethernet_counter_schema(&config).await,
        AuditMode::Dns => audit_dns_peer_schema(&config).await,
        AuditMode::IpsecControls => audit_ipsec_controls_schema(&config).await,
        AuditMode::IpsecMetadata => audit_ipsec_metadata_schema(&config).await,
        AuditMode::Ipsec => audit_ipsec_peer_schema(&config).await,
        AuditMode::ReuseSafe => audit_peer_batch_schema(&config).await,
        AuditMode::PppoeScan => audit_pppoe_discovery_schema(&config).await,
        AuditMode::Pppoe => audit_pppoe_peer_schema(&config).await,
        AuditMode::Sniffer => audit_sniffer_peer_schema(&config).await,
        AuditMode::Dhcpv6 => audit_dhcpv6_peer_schema(&config).await,
        AuditMode::Dhcp => audit_dhcp_peer_schema(&config).await,
        AuditMode::Bgp => audit_bgp_peer_schema(&config).await,
        AuditMode::Diagnostics => audit_diagnostic_peer_schema(&config).await,
        AuditMode::TrafficGenerator => {
            for guest in &mut config.devices {
                if guest.name == "peer-client" {
                    *guest = guest
                        .clone()
                        .with_traffic_generation(if version.as_str().starts_with('7') {
                            TrafficGenerationActivation::Enable
                        } else {
                            TrafficGenerationActivation::Preserve
                        });
                }
            }
            audit_traffic_peer_schema(&config).await
        }
        AuditMode::Throughput => audit_throughput_peer_schema(&config).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guest_pair_concurrency_is_bounded_before_boot() {
        for jobs in ["0", "1", "2", "3"] {
            let args = Args::from_args(
                &["audit_throughput_peers"],
                &["--manifest", "owned.toml", "--output", "report.json", "--jobs", jobs],
            )
            .unwrap();
            assert_eq!(validate_args(&args).is_ok(), matches!(jobs, "1" | "2"));
        }
        let args = Args::from_args(
            &["audit_throughput_peers"],
            &[
                "--manifest",
                "owned.toml",
                "--output",
                "report.json",
                "--catalog",
                "--version",
                "7.24.5",
            ],
        )
        .unwrap();
        assert!(validate_args(&args).is_err());
    }

    #[test]
    fn audit_modes_are_explicit_and_invalid_modes_are_rejected() {
        for mode in [
            "throughput",
            "traffic-generator",
            "diagnostics",
            "bgp",
            "dhcp",
            "dhcpv6",
            "pppoe",
            "pppoe-scan",
            "sniffer",
        ] {
            assert!(
                Args::from_args(
                    &["audit_throughput_peers"],
                    &["--manifest", "owned.toml", "--output", "report.json", "--mode", mode]
                )
                .is_ok()
            );
        }
        assert!(
            Args::from_args(
                &["audit_throughput_peers"],
                &[
                    "--manifest",
                    "owned.toml",
                    "--output",
                    "report.json",
                    "--mode",
                    "unknown"
                ]
            )
            .is_err()
        );
    }
}
