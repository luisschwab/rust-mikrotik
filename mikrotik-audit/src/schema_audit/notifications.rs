// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned interface create/change/remove notification evidence.

use std::io;

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_qemu_runner::audit::audit_interface_notifications;

use super::SchemaAuditReport;
use super::fixture_reads::bootstrap_report;
use super::inventory::CommandExercise;
use super::inventory::CommandInventory;
use super::inventory::CommandOrigin;
use super::inventory::DiscoveryStatus;
use super::inventory::empty_coverage;
use crate::Error;
use crate::Result;

/// Audit root interface notifications on one explicitly configured isolated CHR.
///
/// Verifies owned creation, change, removal, cleanup, and connection reuse.
/// Both live and removed row shapes are strictly decoded. Evidence contains
/// field names only; no event values are retained.
///
/// # Errors
///
/// Returns configuration, startup, command, decoding, or postcondition failures.
/// Independent mutation and cleanup failures retain their structured contexts.
pub async fn audit_listener_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() {
        return Err(Error::Io(io::Error::other(
            "listener audit requires one isolated owned CHR",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned notification guest is missing")))?;
    audit_guest(guest, device.version.as_str(), &device.name).await
}

/// Reuse an already booted owned guest for independently checked listener evidence.
pub(super) async fn audit_guest(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    let evidence = Box::pin(audit_interface_notifications(guest)).await?;
    let mut report = bootstrap_report(version, evidence.responses());
    let mut command = empty_coverage("/interface/listen".to_owned(), CommandOrigin::Fixture);
    command.exercise = CommandExercise::Sampled { rows: evidence.rows() };
    command.assertions = 5;
    for observation in &report.observations {
        command
            .observed_fields
            .extend(observation.observed_fields.iter().cloned());
        command
            .modeled_fields
            .extend(observation.modeled_fields.iter().cloned());
    }
    command.unobserved_model_fields = command
        .modeled_fields
        .difference(&command.observed_fields)
        .cloned()
        .collect();
    report.inventories.push(CommandInventory {
        router: router.into(),
        router_os_version: version.into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: vec![command],
    });
    Ok(report)
}
