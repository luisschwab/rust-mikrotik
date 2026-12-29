// SPDX-License-Identifier: MIT OR Apache-2.0

//! Save inactive binding monitor evidence only after selection and restoration pass.

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::audit::audit_ppp_server_monitors;
use mikrotik_types::api::interface::PppServerMonitor;

use super::SchemaAuditReport;
use super::attach_observations;
use super::observation;
use crate::Result;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::DiscoveryStatus;
use crate::schema_audit::inventory::empty_coverage;

/// Each monitor checks two independently named users by both IDs and names.
pub(super) async fn audit(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    let audit = Box::pin(audit_ppp_server_monitors(guest)).await?;
    let mut observations = Vec::new();
    let mut commands = Vec::new();
    for (command, fields) in audit.fields {
        observations.push(observation::<PppServerMonitor>(version, command, &fields));
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.assertions = 12;
        entry.verified_arguments.extend(["numbers".into(), "once".into()]);
        entry.exercise = CommandExercise::Read { rows: 1 };
        commands.push(entry);
    }
    attach_observations(&mut commands, &observations);
    Ok(SchemaAuditReport {
        observations,
        inventories: vec![CommandInventory {
            router: router.into(),
            router_os_version: version.into(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: vec![],
            commands,
        }],
        ..SchemaAuditReport::default()
    })
}
