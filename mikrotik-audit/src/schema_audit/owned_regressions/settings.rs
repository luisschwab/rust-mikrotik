// SPDX-License-Identifier: MIT OR Apache-2.0

//! Full configuration restoration accompanies the four additional singleton contracts.

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::audit::audit_local_settings;
use mikrotik_types::api::service::RadiusIncoming;
use mikrotik_types::api::snmp::Snmp;
use mikrotik_types::api::tool::Email;
use mikrotik_types::api::tool::Graphing;

use super::SchemaAuditReport;
use super::attach_observations;
use super::observation;
use crate::Result;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::DiscoveryStatus;
use crate::schema_audit::inventory::empty_coverage;

/// Preserve only actual field names and independently checked command outcomes.
pub(super) async fn audit(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    let audit = Box::pin(audit_local_settings(guest)).await?;
    let observations = vec![
        observation::<Snmp>(version, "/snmp/print", &audit.fields["/snmp/print"]),
        observation::<RadiusIncoming>(
            version,
            "/radius/incoming/print",
            &audit.fields["/radius/incoming/print"],
        ),
        observation::<Graphing>(version, "/tool/graphing/print", &audit.fields["/tool/graphing/print"]),
        observation::<Email>(version, "/tool/e-mail/print", &audit.fields["/tool/e-mail/print"]),
    ];
    let mut commands = Vec::new();
    for menu in ["/snmp", "/radius/incoming", "/tool/graphing", "/tool/e-mail"] {
        for operation in ["print", "get", "set", "reset"] {
            let command = format!("{menu}/{operation}");
            let mut entry = empty_coverage(command.clone(), CommandOrigin::Fixture);
            entry.exercise = if audit.unavailable.contains(command.as_str()) {
                CommandExercise::Unavailable(CommandFailure {
                    command,
                    kind: CommandFailureKind::Unsupported,
                    message: "owned nondefault singleton explicitly rejected reset as unavailable".into(),
                })
            } else if matches!(operation, "set" | "reset") {
                entry.assertions = 6;
                CommandExercise::ProbedMutation { assertions: 6 }
            } else {
                entry.assertions = 4;
                CommandExercise::Read { rows: 1 }
            };
            commands.push(entry);
        }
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
