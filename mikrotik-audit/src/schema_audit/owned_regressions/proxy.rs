// SPDX-License-Identifier: MIT OR Apache-2.0

//! Live local traffic supplies strict proxy models and checked command evidence.

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::audit::ProxyResetOutcome;
use mikrotik_qemu_runner::audit::audit_isolated_socks_faults;
use mikrotik_qemu_runner::audit::audit_proxy_runtime;
use mikrotik_types::api::ip::IpService;
use mikrotik_types::api::ip::ProxyConnection;
use mikrotik_types::api::ip::SocksConnection;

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

/// Dedicated guest ownership permits restart-based cleanup of native SOCKS faults.
pub(super) async fn audit_socks_faults(
    guest: &mut MikrotikD,
    version: &str,
    router: &str,
) -> Result<SchemaAuditReport> {
    let audit = Box::pin(audit_isolated_socks_faults(guest)).await?;
    let observations = vec![observation::<SocksConnection>(
        version,
        "/ip/socks/connections/print",
        &audit.fields,
    )];
    let mut commands = Vec::new();
    for command in ["/ip/socks/connections/reset", "/ip/socks/connections/remove"] {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.exercise = if command.ends_with("/reset") && audit.reset == ProxyResetOutcome::Unavailable {
            CommandExercise::Unavailable(CommandFailure {
                command: command.into(),
                kind: CommandFailureKind::Unsupported,
                message: "two positively owned live selectors explicitly rejected the command; inventories unchanged and restart cleanup verified".into(),
            })
        } else {
            entry.assertions = 8;
            CommandExercise::CheckedRejection { assertions: 8 }
        };
        commands.push(entry);
    }
    for command in ["/ip/socks/connections/print", "/ip/socks/connections/get"] {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.assertions = 8;
        entry.exercise = CommandExercise::Read { rows: 2 };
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

/// Native SOCKS mutation defects deliberately receive no resolved-command credit.
pub(super) async fn audit(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    let audit = Box::pin(audit_proxy_runtime(guest)).await?;
    let observations = vec![
        observation::<IpService>(version, "/ip/service/print", &audit.service_fields),
        observation::<ProxyConnection>(version, "/ip/proxy/connections/print", &audit.proxy_fields),
        observation::<SocksConnection>(version, "/ip/socks/connections/print", &audit.socks_fields),
    ];
    let mut commands = Vec::new();
    for command in ["/ip/service/enable", "/ip/service/disable", "/ip/service/set"] {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.assertions = 2;
        entry.exercise = CommandExercise::ProbedMutation { assertions: 2 };
        entry.verified_arguments.insert("numbers".into());
        commands.push(entry);
    }
    for command in [
        "/ip/service/print",
        "/ip/proxy/connections/print",
        "/ip/proxy/connections/get",
        "/ip/socks/connections/print",
        "/ip/socks/connections/get",
    ] {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.assertions = 4;
        entry.exercise = CommandExercise::Read { rows: 2 };
        commands.push(entry);
    }
    let mut removal = empty_coverage("/ip/proxy/connections/remove".into(), CommandOrigin::Fixture);
    removal.assertions = 2;
    removal.exercise = CommandExercise::ProbedMutation { assertions: 2 };
    commands.push(removal);
    for (command, unavailable) in [
        (
            "/ip/proxy/connections/reset",
            audit.proxy_reset == ProxyResetOutcome::Unavailable,
        ),
        ("/ip/socks/connections/reset", audit.socks_reset_unavailable),
    ] {
        if !unavailable && command == "/ip/socks/connections/reset" {
            continue;
        }
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.exercise = if unavailable {
            CommandExercise::Unavailable(CommandFailure {
                command: command.into(),
                kind: CommandFailureKind::Unsupported,
                message: "owned guest explicitly rejected the live runtime reset command".into(),
            })
        } else {
            entry.assertions = 6;
            CommandExercise::CheckedRejection { assertions: 6 }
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
