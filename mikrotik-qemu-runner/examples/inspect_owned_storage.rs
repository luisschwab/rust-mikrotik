// SPDX-License-Identifier: MIT OR Apache-2.0

//! Capture finite read-only storage replies from positively identified factory-owned media.

use core::num::NonZeroUsize;
use core::time::Duration;
use std::env::args_os;
use std::fs;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::Error;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::Result;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::service::Disk;
use serde_json::json;
use tokio::time::timeout;
use tracing::Level;

/// Capture monitor and a two-second read test; arbitrary commands and host disk paths are unavailable.
#[tokio::main]
async fn main() -> Result<()> {
    let mut arguments = args_os().skip(1);
    let manifest = arguments.next().ok_or_else(usage)?;
    let output = arguments.next().ok_or_else(usage)?;
    if arguments.next().is_some() {
        return Err(usage());
    }
    let config = ScenarioConfig::read(manifest)?;
    if config.devices.len() != 1 || !config.links.is_empty() {
        return Err(Error::Config(
            "storage inspection requires one fresh owned guest".into(),
        ));
    }
    let device = &config.devices[0];
    if !device.bootstrap.is_empty()
        || device
            .owned_disks()
            .iter()
            .map(|size| size.size_mib())
            .collect::<Vec<_>>()
            != [64, 96]
        || device.version.as_str().starts_with("6.")
    {
        return Err(Error::Config(
            "storage inspection requires a fresh v7 guest with distinct 64/96 MiB media".into(),
        ));
    }
    init_tracing(Level::INFO).map_err(io::Error::other)?;
    let guest = MikrotikD::spawn(device).await?;
    let client = guest.client().await?;
    let raw = client.call("/disk/print", &[]).await?;
    let disks = Client::decode_rows::<Disk>("/disk/print", &raw)?;
    let id = blank_peer_id(&disks)?;
    let mut captures = vec![json!({"command": "/disk/print", "rows": raw})];
    for (command, attributes) in [
        (
            "/disk/monitor-traffic",
            vec![("numbers", Some(id.as_str())), ("once", None)],
        ),
        (
            "/disk/test",
            vec![
                ("disk", Some(id.as_str())),
                ("direction", Some("read")),
                ("duration", Some("2s")),
                ("thread-count", Some("1")),
                ("freeze-frame-interval", Some("200ms")),
            ],
        ),
    ] {
        let rows = if command == "/disk/test" {
            client
                .sample_stream(
                    command,
                    &attributes,
                    Duration::from_secs(6),
                    NonZeroUsize::new(16)
                        .ok_or_else(|| Error::Config("storage sample row limit must be positive".into()))?,
                )
                .await?
        } else {
            timeout(Duration::from_secs(10), client.call(command, &attributes))
                .await
                .map_err(|_| Error::Tool(format!("{command}: finite storage inspection timed out")))??
        };
        captures.push(json!({"command": command, "rows": rows}));
        // Save actual replies immediately so a later failure does not erase discovery evidence.
        let data = serde_json::to_vec_pretty(&json!({
            "router_os_version": device.version.as_str(), "captures": captures,
        }))
        .map_err(|error| Error::Io {
            operation: "encode storage inspection",
            path: None,
            source: io::Error::other(error.to_string()),
        })?;
        fs::write(&output, data).map_err(|source| Error::Io {
            operation: "write storage inspection",
            path: Some(output.clone().into()),
            source,
        })?;
    }
    Ok(())
}

/// Exactly two fresh runner serials and capacities must identify distinct native row IDs.
fn blank_peer_id(disks: &[Disk]) -> Result<String> {
    if disks.len() != 2 {
        return Err(Error::Config(
            "fresh guest does not expose exactly two owned disks".into(),
        ));
    }
    let mut ids = Vec::new();
    for (serial, size) in [("audit-data-0", 67_108_864), ("audit-data-1", 100_663_296)] {
        let mut selected = disks.iter().filter(|disk| {
            disk.serial.as_deref() == Some(serial)
                && disk.size.is_some_and(|bytes| bytes.bytes() == size)
                && disk.fs.as_deref() == Some("-")
                && disk.mounted == Some(false)
        });
        let disk = selected
            .next()
            .ok_or_else(|| Error::Config("owned blank disk identity is missing".into()))?;
        if selected.next().is_some() {
            return Err(Error::Config("owned blank disk identity is ambiguous".into()));
        }
        ids.push(
            disk.id
                .as_ref()
                .ok_or_else(|| Error::Config("owned disk has no row ID".into()))?
                .to_string(),
        );
    }
    if ids[0] == ids[1] {
        return Err(Error::Config("owned disk IDs alias".into()));
    }
    Ok(ids.remove(1))
}

/// Explain the explicit manifest and native capture destinations.
fn usage() -> Error {
    Error::Config("usage: inspect_owned_storage <manifest.toml> <output.json>".into())
}
