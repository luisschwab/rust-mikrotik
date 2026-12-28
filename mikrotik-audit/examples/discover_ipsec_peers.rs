// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capture sanitized runtime shapes from an explicit owned `IKEv2` pair before modeling them.

use core::time::Duration;
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::OpenOptions;
use std::io;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;

use argh::FromArgs;
use mikrotik_audit::schema_audit::replay::ResponseCapture;
use mikrotik_common::logging::init_tracing;
use mikrotik_common::redaction::redact_command_row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use tokio::time::Instant;
use tokio::time::sleep;
use tokio::time::timeout;
use tracing::Level;

#[derive(FromArgs)]
/// Discover live `IPsec` shapes without awarding typed coverage.
struct Args {
    /// explicit owned ipsec-peers scenario TOML
    #[argh(option)]
    manifest: PathBuf,
    /// new sanitized JSONL destination; existing files are rejected
    #[argh(option)]
    output: PathBuf,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Args = argh::from_env();
    let config = ScenarioConfig::read(&args.manifest)?;
    if config.devices.len() != 2 || config.links.len() != 1 || config.devices[0].version != config.devices[1].version {
        return Err(io::Error::other("IPsec discovery requires one same-version owned pair").into());
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut output = options.open(&args.output)?;
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    let scenario = Box::pin(Scenario::spawn(&config)).await?;
    let mut clients = Vec::new();
    for name in ["peer-client", "peer-server"] {
        clients.push(
            scenario
                .device(name)
                .ok_or_else(|| io::Error::other("missing IPsec role"))?
                .client()
                .await?,
        );
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        timeout(
            Duration::from_secs(15),
            clients[0].call(
                "/ping",
                &[
                    ("address", Some("198.18.77.2")),
                    ("src-address", Some("198.18.77.1")),
                    ("count", Some("3")),
                    ("interval", Some("100ms")),
                ],
            ),
        )
        .await??;
        let mut populated = true;
        for client in &clients {
            for command in ["/ip/ipsec/active-peers/print", "/ip/ipsec/installed-sa/print"] {
                let raw = timeout(Duration::from_secs(15), client.call(command, &[])).await??;
                populated &= !raw.is_empty();
                for row in raw {
                    let sanitized = redact_command_row(command, &row);
                    let synthetic_fields: BTreeSet<_> = row
                        .iter()
                        .filter(|(key, value)| sanitized.get(*key) != Some(*value))
                        .map(|(key, _)| key.clone())
                        .collect();
                    let capture = ResponseCapture {
                        router_os_version: config.devices[0].version.as_str().into(),
                        command: command.into(),
                        fixture: "owned-ipsec-discovery".into(),
                        model: String::new(),
                        projection: None,
                        synthetic_fields,
                        row: sanitized,
                    };
                    let encoded = serde_json::to_vec(&capture).map_err(|error| io::Error::other(error.to_string()))?;
                    output.write_all(&encoded)?;
                    output.write_all(b"\n")?;
                }
            }
        }
        output.flush()?;
        if populated {
            println!(
                "RouterOS {}: captured populated peers and SAs on both guests",
                config.devices[0].version.as_str()
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("IPsec peer or SA rows remained empty; discovery evidence retained").into());
        }
        sleep(Duration::from_millis(200)).await;
    }
}
