// SPDX-License-Identifier: MIT OR Apache-2.0

//! Run owned QKD TLS regression guests sequentially from one explicit TOML manifest.

use std::env::args_os;
use std::io;

use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::Error;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::Result;
use mikrotik_qemu_runner::ScenarioConfig;
use tracing::Level;

#[cfg(unix)]
#[tokio::main]
async fn main() -> Result<()> {
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    let mut arguments = args_os().skip(1);
    let path = arguments
        .next()
        .ok_or_else(|| Error::Config("usage: audit_qkd_tls <manifest.toml>".into()))?;
    if arguments.next().is_some() {
        return Err(Error::Config("usage: audit_qkd_tls <manifest.toml>".into()));
    }
    let config = ScenarioConfig::read(path)?;
    if !config.links.is_empty() {
        return Err(Error::Config("QKD regression requires standalone guests".into()));
    }
    for device in &config.devices {
        let guest = MikrotikD::spawn(device).await?;
        let audit = Box::pin(mikrotik_qemu_runner::audit::audit_qkd_tls(&guest)).await?;
        println!(
            "QKD TLS regression passed: version={} commands={} pending_queries={}",
            device.version.as_str(),
            audit.fields.len(),
            audit.pending_queries
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn main() -> Result<()> {
    Err(Error::Tool(
        "QKD TLS fixture requires private Unix runtime directories".into(),
    ))
}
