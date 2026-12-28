// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credit native queue assignments only after typed transitions and full restoration.

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::audit::audit_interface_queues;
use mikrotik_types::api::queue::QueueInterface;

use super::SchemaAuditReport;
use super::attach_observations;
use super::observation;
use crate::Result;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::DiscoveryStatus;
use crate::schema_audit::inventory::empty_coverage;

/// Values stay private to the guest contract; saved evidence retains field names only.
pub(super) async fn audit(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    let audit = Box::pin(audit_interface_queues(guest)).await?;
    let observations = vec![observation::<QueueInterface>(
        version,
        "/queue/interface/print",
        &audit.fields,
    )];
    let mut commands = Vec::new();
    for operation in ["print", "get", "set"] {
        let mut entry = empty_coverage(format!("/queue/interface/{operation}"), CommandOrigin::Fixture);
        entry.assertions = if operation == "set" { 9 } else { 4 };
        entry.exercise = if operation == "set" {
            entry.verified_arguments.extend(["numbers".into(), "queue".into()]);
            CommandExercise::ProbedMutation { assertions: 9 }
        } else {
            if operation == "get" {
                entry.verified_properties.insert("queue".into());
            }
            CommandExercise::Read {
                rows: if operation == "print" { audit.rows } else { 1 },
            }
        };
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
