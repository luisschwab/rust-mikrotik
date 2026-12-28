// SPDX-License-Identifier: MIT OR Apache-2.0

//! Successful owned TLS delivery is separate evidence from the disabled rejection fixture.

#[cfg(test)]
use std::collections::BTreeSet;

use mikrotik_qemu_runner::Error as QemuError;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::audit::QkdTlsAudit;
use mikrotik_qemu_runner::audit::audit_qkd_provider_tls_observed;
use mikrotik_qemu_runner::audit::audit_qkd_tls;
use mikrotik_types::Row;
use mikrotik_types::api::ip::IpIpsecKeyQkd;
use mikrotik_types::api::ip::QkdCachedKey;
use mikrotik_types::api::ip::QkdKeysReply;
use mikrotik_types::api::ip::QkdStatus;
use mikrotik_types::api::system::SystemKeymatProvider;

use super::SchemaAuditReport;
use super::attach_observations;
use super::observation;
use crate::Result;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::DiscoveryStatus;
use crate::schema_audit::inventory::empty_coverage;
use crate::schema_audit::inventory::failure;
use crate::schema_audit::replay::capture;

/// Return evidence only after all native operations, private comparisons, and cleanup pass.
pub(super) async fn audit(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    let evidence = Box::pin(audit_qkd_tls(guest)).await?;
    Ok(report(version, router, &evidence))
}

/// Provider delivery shares response domains but has independently owned table rows.
pub(super) async fn audit_provider(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    let mut observer = |command, rows: &[Row]| match command {
        "/system/keymat-provider/print" => {
            capture::<SystemKeymatProvider>(version, command, "owned-qkd-provider", rows)
        }
        "/system/keymat-provider/qkd-get-status" => capture::<QkdStatus>(version, command, "owned-qkd-provider", rows),
        _ => capture::<QkdKeysReply>(version, command, "owned-qkd-provider", rows),
    };
    let evidence = Box::pin(audit_qkd_provider_tls_observed(guest, &mut observer)).await?;
    let mut report = report(version, router, &evidence);
    for issue in &evidence.endpoint_failures {
        let failure = match &issue.error {
            QemuError::Client(error) => failure(issue.command, error),
            other => CommandFailure {
                command: issue.command.into(),
                kind: CommandFailureKind::ValueMismatch,
                message: other.to_string(),
            },
        };
        let mut entry = empty_coverage(issue.command.into(), CommandOrigin::Fixture);
        entry.exercise = CommandExercise::Failed(failure);
        report.inventories[0].commands.push(entry);
        report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.into(),
            router: router.into(),
            message: issue.error.to_string(),
        });
    }
    Ok(report)
}

/// The native harness observes exactly five typed response commands.
fn report(version: &str, router: &str, audit: &QkdTlsAudit) -> SchemaAuditReport {
    let mut observations = Vec::new();
    let mut commands = Vec::new();
    for (command, fields) in &audit.fields {
        let row = match command.as_str() {
            "/system/keymat-provider/print" => observation::<SystemKeymatProvider>(version, command, fields),
            "/system/keymat-provider/qkd-get-status" => observation::<QkdStatus>(version, command, fields),
            "/ip/ipsec/key/qkd/print" => observation::<IpIpsecKeyQkd>(version, command, fields),
            "/ip/ipsec/key/qkd/get-status" => observation::<QkdStatus>(version, command, fields),
            "/ip/ipsec/key/qkd/get-key-cached" => observation::<QkdCachedKey>(version, command, fields),
            _ => observation::<QkdKeysReply>(version, command, fields),
        };
        observations.push(row);
        let mut entry = empty_coverage(command.clone(), CommandOrigin::Fixture);
        entry.assertions = 1;
        entry.exercise = if matches!(
            command.as_str(),
            "/ip/ipsec/key/qkd/get-key" | "/ip/ipsec/key/qkd/get-key-cached" | "/system/keymat-provider/qkd-get-key"
        ) {
            CommandExercise::ProbedMutation { assertions: 1 }
        } else {
            CommandExercise::Read { rows: 1 }
        };
        if command.ends_with("/get-key") || command.ends_with("/qkd-get-key") {
            entry
                .verified_arguments
                .extend(["number".into(), "additional-sae-ids".into()]);
        } else if command.ends_with("/get-key-with-ids") || command.ends_with("/qkd-get-key-with-ids") {
            entry.verified_arguments.insert("key-ids".into());
        }
        if command.starts_with("/system/keymat-provider/qkd-") {
            entry.verified_arguments.insert("numbers".into());
        }
        commands.push(entry);
    }
    let provider = audit.fields.contains_key("/system/keymat-provider/print");
    let (menu, operations): (&str, &[&str]) = if provider {
        ("/system/keymat-provider", &["add", "enable", "remove"])
    } else {
        ("/ip/ipsec/key/qkd", &["set", "reset"])
    };
    for operation in operations {
        let mut entry = empty_coverage(format!("{menu}/{operation}"), CommandOrigin::Fixture);
        entry.assertions = 1;
        entry.exercise = CommandExercise::ProbedMutation { assertions: 1 };
        commands.push(entry);
    }
    attach_observations(&mut commands, &observations);
    SchemaAuditReport {
        observations,
        inventories: vec![CommandInventory {
            router: router.into(),
            router_os_version: version.into(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: vec![],
            commands,
        }],
        ..SchemaAuditReport::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_delivery_retains_endpoint_types_and_verified_operands() {
        let mut audit = QkdTlsAudit::default();
        audit.fields.insert(
            "/ip/ipsec/key/qkd/get-status".into(),
            BTreeSet::from(["key-size".into()]),
        );
        audit
            .fields
            .insert("/ip/ipsec/key/qkd/get-key".into(), BTreeSet::from(["keys".into()]));
        let report = report("7.21.4", "owned", &audit);
        let commands = &report.inventories[0].commands;
        let status = commands
            .iter()
            .find(|row| row.command.ends_with("/get-status"))
            .unwrap();
        assert!(status.model.as_ref().unwrap().ends_with("::QkdStatus"));
        assert!(matches!(status.exercise, CommandExercise::Read { rows: 1 }));
        let bulk = commands.iter().find(|row| row.command.ends_with("/get-key")).unwrap();
        assert!(bulk.model.as_ref().unwrap().ends_with("::QkdKeysReply"));
        assert_eq!(
            bulk.verified_arguments,
            BTreeSet::from(["number".into(), "additional-sae-ids".into()])
        );
        assert!(matches!(
            bulk.exercise,
            CommandExercise::ProbedMutation { assertions: 1 }
        ));
    }
}
