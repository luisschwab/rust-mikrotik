// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replay the owned owned software regression contract with bounded local catalog concurrency.

use core::str::FromStr;
use std::error::Error;
use std::io;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_audit::Error as AuditError;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::checkpoint::Checkpoints;
use mikrotik_audit::schema_audit::execution::CatalogRun;
use mikrotik_audit::schema_audit::execution::FixtureKind;
use mikrotik_audit::schema_audit::owned_regressions::audit_binary_file_schema;
use mikrotik_audit::schema_audit::owned_regressions::audit_interface_queue_schema;
use mikrotik_audit::schema_audit::owned_regressions::audit_owned_batch_schema;
use mikrotik_audit::schema_audit::owned_regressions::audit_owned_regression_schema;
use mikrotik_audit::schema_audit::owned_regressions::audit_ppp_server_monitor_schema;
use mikrotik_audit::schema_audit::owned_regressions::audit_proxy_runtime_schema;
#[cfg(unix)]
use mikrotik_audit::schema_audit::owned_regressions::audit_qkd_provider_schema;
#[cfg(unix)]
use mikrotik_audit::schema_audit::owned_regressions::audit_qkd_tls_schema;
use mikrotik_audit::schema_audit::owned_regressions::audit_socks_fault_schema;
use mikrotik_audit::schema_audit::owned_resets::audit_owned_reset_schema;
use mikrotik_audit::schema_audit::owned_resets::audit_owned_vpls_reset_schema;
use mikrotik_audit::schema_audit::replay::enable_capture;
use mikrotik_audit::schema_audit::system_controls::audit_backup_schema;
use mikrotik_audit::schema_audit::system_controls::audit_ssh_host_key_schema;
use mikrotik_audit::schema_audit::system_controls::audit_system_control_schema;
use mikrotik_audit::schema_audit::system_controls::audit_user_key_schema;
use mikrotik_audit::schema_audit::system_controls::audit_wireguard_exchange_schema;
use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::ScenarioConfig;
use tracing::Level;

/// Mutually exclusive contracts share catalog scheduling and checkpoint handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuditMode {
    /// Owned private `WireGuard` configuration exchange.
    WireguardExchange,
    /// Public/private user-key association and deletion.
    UserKeys,
    /// Isolated backup persistence and configuration restoration.
    Backup,
    /// Password, encrypted backup restoration and free-license identity contracts.
    SystemControls,
    /// Local binary API host-key export, regeneration and import.
    SshHostKeys,
    /// Only private binary file creation, copying, readbacks and cleanup.
    Files,
    /// Queue, PPP monitor and proxy contracts on one restored guest.
    ReuseSafe,
    /// Every established owned software regression.
    All,
    /// Configured and active queues on isolated virtual ports.
    InterfaceQueues,
    /// Finite inactive software PPP server binding monitors.
    PppMonitors,
    /// Live proxy state and connection contracts.
    Proxy,
    /// Dedicated SOCKS native-fault checks with restart cleanup.
    SocksFaults,
    /// Files and routing reset state transitions.
    Resets,
    /// Only VPLS signaling reset overrides.
    VplsResets,
    /// Successful key delivery against an owned local mutual TLS KME.
    #[cfg(unix)]
    QkdTls,
    /// Owned provider-table delivery against the local TLS KME.
    #[cfg(unix)]
    QkdProvider,
}

impl FromStr for AuditMode {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "wireguard-exchange" => Ok(Self::WireguardExchange),
            "user-keys" => Ok(Self::UserKeys),
            "backup" => Ok(Self::Backup),
            "system-controls" => Ok(Self::SystemControls),
            "ssh-host-keys" => Ok(Self::SshHostKeys),
            "files" => Ok(Self::Files),
            "reuse-safe" => Ok(Self::ReuseSafe),
            "all" => Ok(Self::All),
            "interface-queues" => Ok(Self::InterfaceQueues),
            "ppp-monitors" => Ok(Self::PppMonitors),
            "proxy" => Ok(Self::Proxy),
            "socks-faults" => Ok(Self::SocksFaults),
            "resets" => Ok(Self::Resets),
            "vpls-resets" => Ok(Self::VplsResets),
            #[cfg(unix)]
            "qkd-tls" => Ok(Self::QkdTls),
            #[cfg(unix)]
            "qkd-provider" => Ok(Self::QkdProvider),
            _ => Err(
                "expected all, files, reuse-safe, interface-queues, ppp-monitors, proxy, socks-faults, resets, vpls-resets, qkd-tls, qkd-provider, system-controls, ssh-host-keys, backup, user-keys, or wireguard-exchange",
            ),
        }
    }
}

/// Exercise owned software contracts on explicitly configured local CHRs.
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
    /// explicit one-guest scenario TOML
    #[argh(option)]
    manifest: PathBuf,
    /// metadata-only JSON evidence destination
    #[argh(option)]
    output: PathBuf,
    /// exercise every catalog release
    #[argh(switch)]
    catalog: bool,
    /// focused release override; repeat as needed
    #[argh(option)]
    version: Vec<RouterOsVersion>,
    /// all, files, reuse-safe, interface-queues, ppp-monitors, proxy, socks-faults, resets, vpls-resets, qkd-tls, or
    /// qkd-provider, system-controls, ssh-host-keys, backup, user-keys, or wireguard-exchange owned contracts
    #[argh(option, default = "AuditMode::All")]
    mode: AuditMode,
    /// maximum concurrent guests, from 1 to 4
    #[argh(option, default = "2")]
    jobs: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    if !(1..=4).contains(&args.jobs) || (args.catalog && !args.version.is_empty()) {
        return Err(io::Error::other("choose 1..=4 jobs and either --catalog or --version").into());
    }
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
        kind: FixtureKind::Owned,
        jobs: args.jobs,
        output: &args.output,
    };
    let report = run
        .run(args.catalog, &args.version, move |config, _| async move {
            run_contract(mode, &config).await
        })
        .await?;
    if !report.is_clean() {
        return Err(io::Error::other(report.format_problems()).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use argh::FromArgs as _;

    use super::Args;
    use super::AuditMode;

    #[test]
    fn explicit_reset_mode_and_conflicting_catalog_selection_are_parsed() {
        let args = Args::from_args(
            &["audit"],
            &[
                "--manifest",
                "owned.toml",
                "--output",
                "report.json",
                "--mode",
                "resets",
                "--catalog",
            ],
        )
        .unwrap();
        assert_eq!(args.mode, AuditMode::Resets);
        assert!(args.catalog);
        assert!("resets,proxy".parse::<AuditMode>().is_err());
    }
}

/// Dispatch one owned contract without mixing fixture work with catalog scheduling.
async fn run_contract(mode: AuditMode, config: &ScenarioConfig) -> Result<SchemaAuditReport, AuditError> {
    match mode {
        AuditMode::WireguardExchange => Box::pin(audit_wireguard_exchange_schema(config)).await,
        AuditMode::UserKeys => Box::pin(audit_user_key_schema(config)).await,
        AuditMode::Backup => Box::pin(audit_backup_schema(config)).await,
        AuditMode::SystemControls => Box::pin(audit_system_control_schema(config)).await,
        AuditMode::SshHostKeys => Box::pin(audit_ssh_host_key_schema(config)).await,
        AuditMode::Files => Box::pin(audit_binary_file_schema(config)).await,
        AuditMode::ReuseSafe => Box::pin(audit_owned_batch_schema(config)).await,
        AuditMode::InterfaceQueues => audit_interface_queue_schema(config).await,
        AuditMode::PppMonitors => Box::pin(audit_ppp_server_monitor_schema(config)).await,
        AuditMode::VplsResets => Box::pin(audit_owned_vpls_reset_schema(config)).await,
        AuditMode::Resets => Box::pin(audit_owned_reset_schema(config)).await,
        AuditMode::SocksFaults => Box::pin(audit_socks_fault_schema(config)).await,
        AuditMode::Proxy => Box::pin(audit_proxy_runtime_schema(config)).await,
        #[cfg(unix)]
        AuditMode::QkdTls => Box::pin(audit_qkd_tls_schema(config)).await,
        #[cfg(unix)]
        AuditMode::QkdProvider => Box::pin(audit_qkd_provider_schema(config)).await,
        AuditMode::All => Box::pin(audit_owned_regression_schema(config)).await,
    }
}
