// SPDX-License-Identifier: MIT OR Apache-2.0

//! Focused binary file lifecycle without unrelated proxy, root or reset contracts.

use std::io;

use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_qemu_runner::audit::audit_binary_files;
use mikrotik_types::api::service::File;
use mikrotik_types::api::service::FileReadChunk;

use super::attach_observations;
use super::file_commands;
use super::observation;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::DiscoveryStatus;

/// Verify private binary creation, copying, empty replacement, getters and cleanup.
///
/// Requires a fresh single owned guest without bootstrap or links. Native contents
/// remain private; the returned report retains only strictly decoded field names.
///
/// # Errors
/// Returns invalid topology, startup, transport, strict decoding, native command,
/// byte-preservation, or cleanup failures with the exact command context.
pub async fn audit_binary_file_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() || !config.devices[0].bootstrap.is_empty() {
        return Err(Error::Io(io::Error::other(
            "binary files require one fresh isolated owned guest",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned binary file guest missing")))?;
    let audit = Box::pin(audit_binary_files(guest)).await?;
    let mut observations = vec![observation::<File>(
        device.version.as_str(),
        "/file/print",
        &audit.file_fields,
    )];
    if !audit.read_unavailable {
        observations.push(observation::<FileReadChunk>(
            device.version.as_str(),
            "/file/read",
            &audit.chunk_fields,
        ));
    }
    let mut commands = file_commands(&audit);
    attach_observations(&mut commands, &observations);
    Ok(SchemaAuditReport {
        observations,
        inventories: vec![CommandInventory {
            router: device.name.clone(),
            router_os_version: device.version.as_str().into(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: vec![],
            commands,
        }],
        ..SchemaAuditReport::default()
    })
}
