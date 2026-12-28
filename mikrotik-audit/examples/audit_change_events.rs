// SPDX-License-Identifier: MIT OR Apache-2.0

//! Audit owned interface notifications, optionally on every catalog release.

use std::error::Error;
use std::fs;
use std::io;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::SchemaTargetFailure;
use mikrotik_audit::schema_audit::notifications::audit_listener_schema;
use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::ScenarioConfig;
use tracing::Level;

/// Exercise an explicitly configured local CHR.
#[derive(FromArgs)]
struct Args {
    /// explicit notification scenario TOML
    #[argh(option)]
    manifest: PathBuf,
    /// write field-name-only evidence to this JSON file
    #[argh(option)]
    output: PathBuf,
    /// run sequentially on every catalog release (long PR verification)
    #[argh(switch)]
    catalog: bool,
    /// override the guest release; repeat for a focused subset
    #[argh(option)]
    version: Vec<RouterOsVersion>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    if args.catalog && !args.version.is_empty() {
        return Err(io::Error::other("--catalog and --version are mutually exclusive").into());
    }
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    let template = ScenarioConfig::read(&args.manifest)?;
    let versions = if args.catalog {
        ROUTEROS_VERSIONS.to_vec()
    } else if args.version.is_empty() {
        vec![
            template
                .devices
                .first()
                .ok_or_else(|| io::Error::other("notification manifest has no routers"))?
                .version,
        ]
    } else {
        args.version
    };
    let mut report = SchemaAuditReport::default();
    for version in versions {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = version;
        }
        let evidence = audit_listener_schema(&config).await;
        match evidence {
            Ok(evidence) => report.merge(evidence),
            Err(error) => report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.as_str().to_owned(),
                router: "notification-client".to_owned(),
                message: error.to_string(),
            }),
        }
        fs::write(&args.output, serde_json::to_string_pretty(&report)?)?;
        println!(
            "RouterOS {}: saved notification evidence to {}",
            version.as_str(),
            args.output.display()
        );
    }
    if !report.is_clean() {
        return Err(io::Error::other(report.format_problems()).into());
    }
    println!(
        "Notification audit passed with {} field observations",
        report.observations.len()
    );
    Ok(())
}
