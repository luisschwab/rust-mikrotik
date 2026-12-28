// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate asserted bootstrap profiles without collecting unrelated endpoints.

use std::env::args_os;
use std::fs;
use std::io;

use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::Error;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::Result;
use mikrotik_qemu_runner::ScenarioConfig;
use serde_json::json;
use tracing::Level;

/// An explicit manifest and field-name-only report path are required.
#[tokio::main]
async fn main() -> Result<()> {
    let mut arguments = args_os().skip(1);
    let manifest = arguments.next().ok_or_else(usage)?;
    let output = arguments.next().ok_or_else(usage)?;
    if arguments.next().is_some() {
        return Err(usage());
    }
    let config = ScenarioConfig::read(manifest)?;
    if config.devices.is_empty() || config.devices.len() > 4 || !config.links.is_empty() {
        return Err(Error::Config(
            "bootstrap audit requires 1..=4 standalone owned guests".into(),
        ));
    }
    if config
        .devices
        .iter()
        .any(|guest| !guest.bootstrap.iter().any(|step| step.expectation.is_some()))
    {
        return Err(Error::Config(
            "each bootstrap audit guest requires asserted command readback".into(),
        ));
    }
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    let mut evidence = Vec::new();
    // Sequential guests keep this diagnostic within one owned guest slot globally.
    for device in &config.devices {
        let guest = MikrotikD::spawn(device).await?;
        let typed = guest
            .bootstrap_response_audits()
            .iter()
            .map(|response| {
                json!({
                    "command": response.command(),
                    "model": response.model(),
                    "observed_fields": response.observed_fields(),
                })
            })
            .collect::<Vec<_>>();
        evidence.push(json!({
            "router_os_version": device.version.as_str(),
            "router": device.name,
            "completed_steps": device.bootstrap.len(),
            "asserted_steps": device.bootstrap.iter().filter(|step| step.expectation.is_some()).count(),
            "typed_responses": typed,
        }));
    }
    let encoded = serde_json::to_vec_pretty(&evidence).map_err(|error| Error::Io {
        operation: "serialize bootstrap audit",
        path: None,
        source: io::Error::other(error.to_string()),
    })?;
    fs::write(&output, encoded).map_err(|source| Error::Io {
        operation: "write bootstrap audit",
        path: Some(output.into()),
        source,
    })?;
    Ok(())
}

/// Keep command-line errors consistent without accepting implicit configuration.
fn usage() -> Error {
    Error::Config("usage: audit_bootstrap <manifest.toml> <output.json>".into())
}
