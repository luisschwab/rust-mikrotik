// SPDX-License-Identifier: MIT OR Apache-2.0

//! Inspect exact public CLI grammars on one owned CHR, preserving native metadata rows.

use core::time::Duration;
use std::env::args_os;
use std::io;
use std::io::Write as _;

use mikrotik_client::Error as ClientError;
use mikrotik_common::serde::deserialize_with_ignored;
use mikrotik_qemu_runner::Error;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::Result;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::console::ConsoleSyntax;
use serde_json::json;
use serde_json::to_vec;
use tokio::time::timeout;

/// Bound each native syntax query independently of guest startup.
const GRAMMAR_DEADLINE: Duration = Duration::from_secs(10);

/// The explicit manifest and one or more comma-separated console paths are positional arguments.
#[tokio::main]
async fn main() -> Result<()> {
    let mut arguments = args_os().skip(1);
    let manifest = arguments.next().ok_or_else(|| {
        Error::Config("usage: inspect_command_grammar <manifest.toml> <console,path> [<console,path> ...]".into())
    })?;
    let paths = arguments
        .map(|path| {
            path.into_string()
                .map_err(|_| Error::Config("console grammar paths must be UTF-8".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    if paths.is_empty() || paths.iter().any(String::is_empty) {
        return Err(Error::Config(
            "provide at least one nonempty console grammar path".into(),
        ));
    }
    let config = ScenarioConfig::read(manifest)?;
    if config.devices.len() != 1 || !config.links.is_empty() {
        return Err(Error::Config(
            "grammar inspection requires one owned guest and no links".into(),
        ));
    }
    let device = config.devices[0].clone().with_serial_console(true);
    let guest = MikrotikD::spawn(&device).await?;
    let client = guest.client().await?;
    for path in paths {
        let rows = timeout(
            GRAMMAR_DEADLINE,
            client.call(
                "/console/inspect",
                &[("request", Some("syntax")), ("path", Some(path.as_str()))],
            ),
        )
        .await
        .map_err(|_| {
            Error::Client(ClientError::Timeout {
                operation: "/console/inspect syntax",
                duration: GRAMMAR_DEADLINE,
            })
        })??;
        for row in &rows {
            let mut ignored = Vec::new();
            deserialize_with_ignored::<ConsoleSyntax, _>(row, |field| ignored.push(field.to_string()))
                .map_err(|error| Error::Config(format!("/console/inspect syntax {path}: {error}")))?;
            if !ignored.is_empty() {
                return Err(Error::Config(format!(
                    "/console/inspect syntax {path}: unmodeled metadata fields {ignored:?}"
                )));
            }
        }
        // Syntax metadata has public grammar names only. Preserve the native rows,
        // rather than serializing optional model defaults into invented observations.
        let capture = json!({
            "router_os_version": device.version.as_str(),
            "path": path,
            "rows": rows,
        });
        let mut output = io::stdout().lock();
        let encoded = to_vec(&capture).map_err(|error| Error::Io {
            operation: "write native grammar JSON",
            path: None,
            source: io::Error::other(error.to_string()),
        })?;
        output.write_all(&encoded)?;
        output.write_all(b"\n")?;
    }
    Ok(())
}
