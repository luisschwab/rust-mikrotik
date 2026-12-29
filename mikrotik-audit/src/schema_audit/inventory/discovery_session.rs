// SPDX-License-Identifier: MIT OR Apache-2.0

//! Temporary discovery users and configuration drift checks.

use std::path::Path;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use mikrotik_qemu_runner::MikrotikDConfig;
use tracing::info;

use super::CommandFailure;
use super::CommandFailureKind;
use super::CommandInventory;
use super::DiscoveryStatus;
use super::Probe;
use super::serial_discovery;

/// A temporary full-rights account avoids the first-login password wizard on v6.
pub(super) async fn discover_with_temporary_user(
    probe: &mut Probe<'_>,
    config: &MikrotikDConfig,
    socket: &Path,
) -> CommandInventory {
    const USER: &str = "chr-audit-console";
    let mut inventory = CommandInventory {
        router: config.name.clone(),
        router_os_version: config.version.as_str().to_owned(),
        discovery: DiscoveryStatus::Incomplete,
        discovery_failures: Vec::new(),
        commands: Vec::new(),
    };
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let password = format!("ChrAudit{nonce:x}!");
    if let Err(mut error) = probe
        .call(
            "/user/add",
            &[
                ("name", Some(USER)),
                ("group", Some("full")),
                ("password", Some(&password)),
            ],
        )
        .await
    {
        "could not create temporary console audit account".clone_into(&mut error.message);
        inventory.discovery_failures.push(error);
        return inventory;
    }
    let rows_before = read_config_row_counts(probe).await;
    inventory = serial_discovery::discover(
        socket.to_owned(),
        config,
        USER.to_owned(),
        password,
        probe,
        rows_before.pools,
    )
    .await;
    let rows_after = read_config_row_counts(probe).await;
    info!(
        router = %config.name,
        version = config.version.as_str(),
        ?rows_before,
        ?rows_after,
        "serial discovery configured row readback"
    );
    for command in changed_configured_row_counts(rows_before, rows_after) {
        inventory.discovery_failures.push(CommandFailure {
            command: command.to_owned(),
            kind: CommandFailureKind::ValueMismatch,
            message: "configured rows changed or could not be verified after serial discovery".to_owned(),
        });
    }
    match probe.call("/user/print", &[]).await {
        Ok(rows) => {
            if let Some(id) = rows
                .iter()
                .find(|row| row.get("name").is_some_and(|name| name == USER))
                .and_then(|row| row.get(".id"))
            {
                if let Err(error) = probe.call("/user/remove", &[("numbers", Some(id))]).await {
                    inventory.discovery_failures.push(error);
                }
            } else {
                inventory.discovery_failures.push(CommandFailure {
                    command: "/user/print".to_owned(),
                    kind: CommandFailureKind::Decoding,
                    message: "temporary console audit account was not found for cleanup".to_owned(),
                });
            }
        }
        Err(error) => inventory.discovery_failures.push(error),
    }
    if !inventory.discovery_failures.is_empty() {
        inventory.discovery = DiscoveryStatus::Incomplete;
    }
    inventory
}

/// Counts of unrelated configured families that serial help must preserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ConfigRowCounts {
    /// Configured IPv4 pools, including pools used by fixtures.
    pub(super) pools: Option<usize>,
    /// Configured RADIUS servers.
    pub(super) radius: Option<usize>,
    /// Configured hotspot servers.
    pub(super) hotspots: Option<usize>,
}

/// Read counts without retaining potentially sensitive row values.
pub(super) async fn read_config_row_counts(probe: &mut Probe<'_>) -> ConfigRowCounts {
    let pools = probe.call("/ip/pool/print", &[]).await.ok().map(|rows| rows.len());
    let radius = probe.call("/radius/print", &[]).await.ok().map(|rows| rows.len());
    let hotspots = probe.call("/ip/hotspot/print", &[]).await.ok().map(|rows| rows.len());
    ConfigRowCounts {
        pools,
        radius,
        hotspots,
    }
}

/// A missing read is also a regression: it cannot establish preservation.
pub(super) fn changed_configured_row_counts(before: ConfigRowCounts, after: ConfigRowCounts) -> Vec<&'static str> {
    [
        ("/ip/pool/print", before.pools, after.pools),
        ("/radius/print", before.radius, after.radius),
        ("/ip/hotspot/print", before.hotspots, after.hotspots),
    ]
    .into_iter()
    .filter_map(|(command, expected, actual)| (expected.is_none() || expected != actual).then_some(command))
    .collect()
}
