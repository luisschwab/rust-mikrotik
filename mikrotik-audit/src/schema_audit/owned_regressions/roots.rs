// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owned local resolution, echo, and history contracts reuse the same guest.

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::audit::LogBufferAudit;
use mikrotik_qemu_runner::audit::audit_history_replay;
use mikrotik_qemu_runner::audit::audit_local_import;
use mikrotik_qemu_runner::audit::audit_local_logging;
use mikrotik_qemu_runner::audit::audit_local_resolution;
use mikrotik_qemu_runner::audit::audit_log_buffers;
use mikrotik_qemu_runner::audit::audit_loopback_ping;
use mikrotik_qemu_runner::audit::audit_script_jobs;
use mikrotik_qemu_runner::audit::audit_script_traps;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::ip::DnsStaticEntry;
use mikrotik_types::api::system::HistoryEntry;
use mikrotik_types::api::system::LogEntry;
use mikrotik_types::api::system::LoggingAction;
use mikrotik_types::api::system::Script;
use mikrotik_types::api::system::ScriptJob;
use mikrotik_types::api::tool::PingResult;

use super::SchemaAuditReport;
use super::attach_observations;
use super::observation;
use crate::Result;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandFailure;
use crate::schema_audit::inventory::CommandFailureKind;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::CommandOrigin;
use crate::schema_audit::inventory::DiscoveryStatus;
use crate::schema_audit::inventory::empty_coverage;

/// Return metadata only after all local postconditions and cleanup have passed.
pub(super) async fn audit(guest: &MikrotikD, version: &str, router: &str) -> Result<SchemaAuditReport> {
    let jobs = Box::pin(audit_script_jobs(guest)).await?;
    let scripts = Box::pin(audit_script_traps(guest)).await?;
    let log = Box::pin(audit_local_logging(guest)).await?;
    let buffers = Box::pin(audit_log_buffers(guest)).await?;
    let imported = Box::pin(audit_local_import(guest)).await?;
    let dns = Box::pin(audit_local_resolution(guest)).await?;
    let ping = Box::pin(audit_loopback_ping(guest)).await?;
    let history = Box::pin(audit_history_replay(guest)).await?;
    let mut observations = vec![
        observation::<ScriptJob>(version, "/system/script/job/print", &jobs.fields),
        observation::<Script>(version, "/system/script/print", &scripts),
        observation::<LogEntry>(version, "/log/print", &log),
        observation::<LogEntry>(version, "/log/print", &buffers.log_fields),
        observation::<LoggingAction>(version, "/system/logging/action/print", &buffers.action_fields),
        observation::<Bridge>(version, "/interface/bridge/print", &imported.bridge_fields),
        observation::<DnsStaticEntry>(version, "/ip/dns/static/print", &dns),
        observation::<HistoryEntry>(version, "/system/history/print", &history),
    ];
    let mut commands = Vec::new();
    for (command, mutation, assertions) in [
        ("/system/script/job/get", false, 4),
        ("/system/script/job/print", false, 3),
        ("/system/script/job/remove", true, 4),
        ("/system/script/print", false, 4),
        ("/system/script/get", false, 4),
        ("/system/script/set", true, 8),
        ("/system/script/add", true, 4),
        ("/system/script/remove", true, 4),
        ("/log/info", true, 4),
        ("/log/warning", true, 4),
        ("/log/error", true, 4),
        ("/log/debug", true, 4),
        ("/log/print", false, 8),
        ("/import", true, 6),
        ("/interface/bridge/print", false, 4),
        ("/resolve", false, 4),
        ("/undo", true, 2),
        ("/redo", true, 2),
        ("/system/history/print", false, 1),
        ("/ip/dns/static/print", false, 2),
    ] {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.assertions = assertions;
        entry.exercise = if mutation {
            CommandExercise::ProbedMutation { assertions }
        } else {
            CommandExercise::Read { rows: 1 }
        };
        if command == "/import" {
            entry.verified_arguments.insert("file-name".into());
        }
        if command == "/resolve" {
            entry.verified_arguments.insert("domain-name".into());
        }
        commands.push(entry);
    }
    commands.push(buffer_clear(&buffers));
    commands.extend(job_rejections(jobs.reset_unavailable));
    let mut run = empty_coverage("/system/script/run".into(), CommandOrigin::Fixture);
    run.assertions = 24;
    run.exercise = CommandExercise::CheckedRejection { assertions: 24 };
    commands.push(run);
    for (command, fields) in ping.fields {
        observations.push(observation::<PingResult>(version, &command, &fields));
        let mut entry = empty_coverage(command, CommandOrigin::Fixture);
        entry.assertions = 10;
        entry.exercise = CommandExercise::Read { rows: 5 };
        entry.verified_arguments.insert("count".into());
        commands.push(entry);
    }
    if ping.alias_unavailable {
        let mut entry = empty_coverage("/tool/ping".into(), CommandOrigin::Fixture);
        entry.exercise = CommandExercise::Unavailable(CommandFailure {
            command: entry.command.clone(),
            kind: CommandFailureKind::Unsupported,
            message: "owned guest explicitly rejected the finite ping alias".into(),
        });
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

/// These are captured native failures on valid live rows, never successful field changes.
fn job_rejections(reset_unavailable: bool) -> Vec<CommandCoverage> {
    [
        "/system/script/job/comment",
        "/system/script/job/set",
        "/system/script/job/reset",
    ]
    .into_iter()
    .map(|command| {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.exercise = if command == "/system/script/job/reset" && reset_unavailable {
            CommandExercise::Unavailable(CommandFailure {
                command: command.into(),
                kind: CommandFailureKind::Unsupported,
                message: "reset explicitly unavailable with positively owned sleeping job IDs".into(),
            })
        } else {
            entry.assertions = 6;
            CommandExercise::CheckedRejection { assertions: 6 }
        };
        entry
    })
    .collect()
}

/// Targeted buffer clearing credits its argument only after positive isolation succeeds.
fn buffer_clear(audit: &LogBufferAudit) -> CommandCoverage {
    let mut clear = empty_coverage("/system/logging/action/clear".into(), CommandOrigin::Fixture);
    clear.exercise = if audit.clear_unavailable {
        CommandExercise::Unavailable(CommandFailure {
            command: clear.command.clone(),
            kind: CommandFailureKind::Unsupported,
            message: "owned populated memory action explicitly rejected clear as unsupported".into(),
        })
    } else {
        clear.assertions = 6;
        clear.verified_arguments.insert("action".into());
        CommandExercise::ProbedMutation { assertions: 6 }
    };
    clear
}
