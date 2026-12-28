// SPDX-License-Identifier: MIT OR Apache-2.0

//! Spawn one CHR device, query `/system/resource/print`, and shut it down.

use std::io;
use std::path::PathBuf;

use mikrotik_common::info_with_label;
use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::Result;
use mikrotik_qemu_runner::ScenarioConfig;
use tracing::Level;

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing(Level::INFO).map_err(io::Error::other)?;

    let scenario_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scenarios")
        .join("one-router.toml");
    let scenario_conf = ScenarioConfig::read(scenario_path)?;
    let mikrotikd_conf = scenario_conf
        .devices
        .first()
        .expect("one-router scenario has one device");

    info_with_label!(mikrotikd_conf.name, "Starting device");
    let device = MikrotikD::spawn(mikrotikd_conf).await?;
    info_with_label!(device.name(), "API is ready at {}", device.api_socket());

    let mikrotikd_client = device.client().await?;

    info_with_label!(device.name(), "Querying /system/resource/print");
    let response = mikrotikd_client.call("/system/resource/print", &[]).await?;

    info_with_label!(device.name(), "Resource query completed with {} row(s)", response.len());
    info_with_label!(device.name(), "Run artifacts written to {}", device.run_dir().display());

    Ok(())
}
