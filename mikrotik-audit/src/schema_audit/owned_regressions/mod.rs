// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared-guest software contracts for version stress regressions.
mod files;
pub use files::audit_binary_file_schema;
mod interface_queues;
mod ppp_monitors;
mod proxy;
#[cfg(unix)]
mod qkd;
mod roots;
mod settings;
use core::any::type_name;
use std::collections::BTreeSet;
use std::io;

use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_qemu_runner::audit::BinaryFileAudit;
use mikrotik_qemu_runner::audit::BinaryFileCopyOutcome;
use mikrotik_qemu_runner::audit::audit_binary_files;
use mikrotik_qemu_runner::audit::audit_binary_script_environment;
use mikrotik_qemu_runner::audit::audit_virtual_mac_noops;
use mikrotik_types::api::service::File;
use mikrotik_types::api::service::FileReadChunk;
use mikrotik_types::api::system::ScriptEnvironment;
use tokio::time::Instant;

use super::SchemaAuditReport;
use super::SchemaObservation;
use super::execution::FixtureKind;
use super::execution::MeasuredAudit;
use super::inventory::CommandCoverage;
use super::inventory::CommandExercise;
use super::inventory::CommandFailure;
use super::inventory::CommandFailureKind;
use super::inventory::CommandInventory;
use super::inventory::CommandOrigin;
use super::inventory::DiscoveryStatus;
use super::inventory::empty_coverage;
use super::model_fields::declared_fields;
use crate::Error;
use crate::Result;

/// Exercise isolated interface queue changes and full restoration on a fresh local CHR.
///
/// # Errors
/// Returns invalid configuration, startup, API, strict decoding, or postcondition failures.
pub async fn audit_interface_queue_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1
        || !config.links.is_empty()
        || !config.devices[0].bootstrap.is_empty()
        || config.devices[0].isolated_ethernet_ports() == 0
    {
        return Err(Error::Io(io::Error::other(
            "queue audit requires one fresh guest with an isolated ether2",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned queue guest missing")))?;
    interface_queues::audit(guest, device.version.as_str(), &device.name).await
}

/// Check finite inactive PPP server monitors on one fresh disposable guest.
///
/// # Errors
/// Returns configuration, startup, API, strict decoding or restoration failures.
pub async fn audit_ppp_server_monitor_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() || !config.devices[0].bootstrap.is_empty() {
        return Err(Error::Io(io::Error::other(
            "PPP monitor audit requires one fresh guest",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned PPP monitor guest missing")))?;
    ppp_monitors::audit(guest, device.version.as_str(), &device.name).await
}

/// Exercise provider-table QKD delivery against an owned local authenticated KME.
///
/// # Errors
/// Returns invalid topology, native availability, decoding, ownership or cleanup failures.
#[cfg(unix)]
pub async fn audit_qkd_provider_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() || !config.devices[0].bootstrap.is_empty() {
        return Err(Error::Io(io::Error::other(
            "QKD providers require one fresh owned guest",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned QKD provider guest missing")))?;
    qkd::audit_provider(guest, device.version.as_str(), &device.name).await
}

/// Exercise successful QKD delivery against a mutually authenticated local TLS KME.
///
/// # Errors
/// Returns invalid ownership/configuration, unavailable QKD, startup, strict
/// decoding, private postcondition, or cleanup failures. Use supported releases.
#[cfg(unix)]
pub async fn audit_qkd_tls_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() {
        return Err(Error::Io(io::Error::other(
            "QKD TLS audit requires one isolated owned guest",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned QKD guest missing")))?;
    qkd::audit(guest, device.version.as_str(), &device.name).await
}

/// Audit binary files, private globals, and notifications on one owned isolated CHR.
///
/// Credit requires checked binary and empty replacement, typed readbacks, and
/// cleanup. The returned metadata contains no file contents.
///
/// # Errors
/// Returns configuration, startup, transport, decoding, or postcondition failures.
pub async fn audit_owned_regression_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() {
        return Err(Error::Io(io::Error::other(
            "binary file audit requires one isolated owned CHR",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned binary file guest is missing")))?;
    if device.isolated_ethernet_ports() > 0 {
        Box::pin(audit_virtual_mac_noops(guest)).await?;
    }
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
    let script_fields = Box::pin(audit_binary_script_environment(guest)).await?;
    observations.push(observation::<ScriptEnvironment>(
        device.version.as_str(),
        "/system/script/environment/print",
        &script_fields,
    ));
    let mut commands = file_commands(&audit);
    commands.extend(script_commands());
    if device.isolated_ethernet_ports() > 0 {
        let mut entry = empty_coverage("/interface/ethernet/reset-mac-address".into(), CommandOrigin::Fixture);
        entry.assertions = 8;
        entry.exercise = CommandExercise::CheckedNoOp { assertions: 8 };
        commands.push(entry);
    }
    for command in ["/global", "/local", "/set"] {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.assertions = 6;
        entry.exercise = CommandExercise::CheckedNoOp { assertions: 6 };
        commands.push(entry);
    }
    attach_observations(&mut commands, &observations);
    let mut report = SchemaAuditReport {
        observations,
        inventories: vec![CommandInventory {
            router: device.name.clone(),
            router_os_version: device.version.as_str().into(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: vec![],
            commands,
        }],
        ..SchemaAuditReport::default()
    };
    if device.isolated_ethernet_ports() > 0 {
        report.merge(interface_queues::audit(guest, device.version.as_str(), &device.name).await?);
    }
    report.merge(proxy::audit(guest, device.version.as_str(), &device.name).await?);
    report.merge(ppp_monitors::audit(guest, device.version.as_str(), &device.name).await?);
    report.merge(roots::audit(guest, device.version.as_str(), &device.name).await?);
    report.merge(settings::audit(guest, device.version.as_str(), &device.name).await?);
    report.merge(super::notifications::audit_guest(guest, device.version.as_str(), &device.name).await?);
    report.merge(super::owned_resets::audit_guest(guest, device.version.as_str(), &device.name).await?);
    Ok(report)
}

/// Preserve only field names after strict binary decoding has succeeded.
fn observation<T: serde::de::DeserializeOwned>(
    version: &str,
    command: &str,
    fields: &BTreeSet<String>,
) -> SchemaObservation {
    SchemaObservation {
        router_os_version: version.into(),
        command: command.into(),
        model: type_name::<T>().into(),
        observed_fields: fields.clone(),
        ignored_fields: BTreeSet::new(),
        modeled_fields: declared_fields::<T>(),
    }
}

/// Binary variable evidence is credited only after creation, replacements, getters, and cleanup pass.
fn script_commands() -> Vec<CommandCoverage> {
    [
        ("/execute", true, 1),
        ("/system/script/environment/set", true, 4),
        ("/system/script/environment/remove", true, 1),
        ("/system/script/environment/get", false, 3),
        ("/system/script/environment/print", false, 3),
    ]
    .into_iter()
    .map(|(command, mutation, assertions)| {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.assertions = assertions;
        entry.exercise = if mutation {
            CommandExercise::ProbedMutation { assertions }
        } else {
            CommandExercise::Read { rows: 1 }
        };
        entry
    })
    .collect()
}

/// Attach actual file row observations to independently checked command contracts.
fn file_commands(audit: &BinaryFileAudit) -> Vec<CommandCoverage> {
    let mut commands: Vec<_> = [
        ("/file/add", audit.add_unavailable, true, 1),
        ("/file/copy", audit.copy == BinaryFileCopyOutcome::Unsupported, true, 8),
        ("/file/set", false, true, 4),
        ("/file/get", false, false, 4),
        ("/file/print", false, false, 4),
        ("/file/read", audit.read_unavailable, false, 6),
        ("/file/remove", false, true, 1),
    ]
    .into_iter()
    .map(|(command, unavailable, mutation, assertions)| {
        let mut entry = empty_coverage(command.into(), CommandOrigin::Fixture);
        entry.exercise = if unavailable {
            CommandExercise::Unavailable(CommandFailure {
                command: command.into(),
                kind: CommandFailureKind::Unsupported,
                message: "owned guest explicitly rejected the finite binary file command".into(),
            })
        } else if mutation {
            CommandExercise::ProbedMutation { assertions }
        } else {
            CommandExercise::Read { rows: 1 }
        };
        if !unavailable {
            entry.assertions = assertions;
            if command == "/file/copy" {
                entry.verified_arguments.extend(["number".into(), "name".into()]);
            }
            if command == "/file/read" {
                entry
                    .verified_arguments
                    .extend(["file".into(), "offset".into(), "chunk-size".into()]);
            }
        }
        entry
    })
    .collect();
    let mut reset = empty_coverage("/file/reset".into(), CommandOrigin::Fixture);
    reset.exercise = if audit.reset_unavailable {
        CommandExercise::Unavailable(CommandFailure {
            command: "/file/reset".into(),
            kind: CommandFailureKind::Unsupported,
            message: "reset explicitly unavailable on the positively owned binary file".into(),
        })
    } else {
        reset.assertions = 5;
        CommandExercise::CheckedNoOp { assertions: 5 }
    };
    commands.push(reset);
    commands
}

/// Populated print proof must retain its actual strict model, rather than becoming untyped evidence.
fn attach_observations(commands: &mut [CommandCoverage], observations: &[SchemaObservation]) {
    for entry in commands {
        if let Some(observation) = observations
            .iter()
            .find(|observation| observation.command == entry.command)
        {
            entry.model = Some(observation.model.clone());
            entry.observed_fields.clone_from(&observation.observed_fields);
            entry.modeled_fields.clone_from(&observation.modeled_fields);
            entry.unobserved_model_fields = entry
                .modeled_fields
                .difference(&entry.observed_fields)
                .cloned()
                .collect();
        }
    }
}

/// Audit live proxy commands alone on one isolated local CHR.
///
/// # Errors
/// Returns configuration, startup, live traffic, or postcondition failures.
pub async fn audit_proxy_runtime_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() {
        return Err(Error::Io(io::Error::other(
            "proxy audit requires one isolated owned CHR",
        )));
    }
    let device = &config.devices[0];
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned proxy guest is missing")))?;
    proxy::audit(guest, device.version.as_str(), &device.name).await
}

/// Audit native SOCKS faults and restart cleanup on a dedicated isolated local CHR.
///
/// # Errors
/// Returns configuration, startup, unexpected native outcomes, or cleanup failures.
pub async fn audit_socks_fault_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() {
        return Err(Error::Io(io::Error::other(
            "SOCKS fault audit requires one isolated owned CHR",
        )));
    }
    let device = &config.devices[0];
    let mut scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device_mut(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned SOCKS fault guest is missing")))?;
    proxy::audit_socks_faults(guest, device.version.as_str(), &device.name).await
}

/// Run queue, inactive PPP monitor, and proxy contracts on one disposable guest.
///
/// Each helper verifies restoration before returning. Interface IDs, names,
/// and types are also checked between contracts; a failure discards the guest.
/// Destructive reset and restart contracts remain outside this batch.
///
/// # Errors
/// Returns invalid configuration, startup, connection, or initial baseline errors.
/// Later failures remain alongside completed evidence.
pub async fn audit_owned_batch_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit_owned_batch_measured(config).await.map(|measured| measured.report)
}

/// Run compatible owned contracts and retain startup, probe, and cleanup durations.
///
/// # Errors
/// Returns invalid configuration, startup, connection, or baseline collection errors.
pub async fn audit_owned_batch_measured(config: &ScenarioConfig) -> Result<MeasuredAudit> {
    if config.devices.len() != 1
        || !config.links.is_empty()
        || !config.devices[0].bootstrap.is_empty()
        || config.devices[0].isolated_ethernet_ports() == 0
    {
        return Err(Error::Io(io::Error::other(
            "owned batch requires one fresh isolated guest with ether2",
        )));
    }
    let device = &config.devices[0];
    let boot = Instant::now();
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let boot_ms = boot.elapsed().as_secs_f64() * 1000.0;
    let setup = Instant::now();
    let guest = scenario
        .device(&device.name)
        .ok_or_else(|| Error::Io(io::Error::other("owned batch guest missing")))?;
    let client = guest.client().await?;
    let mut baseline = client
        .call("/interface/print", &[(".proplist", Some(".id,name,type"))])
        .await
        .map_err(Error::Client)?;
    baseline.sort();
    let setup_ms = setup.elapsed().as_secs_f64() * 1000.0;
    let mut probe_ms = 0.0;
    let mut cleanup_ms = 0.0;
    let mut report = SchemaAuditReport::default();
    for &contract in FixtureKind::Owned.reuse_modes() {
        let started = Instant::now();
        let result = match contract {
            "interface-queues" => Box::pin(interface_queues::audit(guest, device.version.as_str(), &device.name)).await,
            "ppp-monitors" => Box::pin(ppp_monitors::audit(guest, device.version.as_str(), &device.name)).await,
            _ => Box::pin(proxy::audit(guest, device.version.as_str(), &device.name)).await,
        };
        let result = match result {
            Ok(evidence) => {
                report.merge(evidence);
                Ok(())
            }
            Err(error) => Err(error),
        };
        probe_ms += started.elapsed().as_secs_f64() * 1000.0;
        let cleanup = Instant::now();
        let restored = async {
            let mut current = client
                .call("/interface/print", &[(".proplist", Some(".id,name,type"))])
                .await
                .map_err(Error::Client)?;
            current.sort();
            if current != baseline {
                return Err(Error::Io(io::Error::other(
                    "/interface/print: owned batch baseline changed",
                )));
            }
            Ok(())
        }
        .await;
        cleanup_ms += cleanup.elapsed().as_secs_f64() * 1000.0;
        for error in [result.err(), restored.err()].into_iter().flatten() {
            report.target_failures.push(super::SchemaTargetFailure {
                router_os_version: device.version.as_str().into(),
                router: device.name.clone(),
                message: format!("{contract}: {error}"),
            });
        }
        if !report.is_clean() {
            break;
        }
    }
    Ok(MeasuredAudit {
        resumed_evidence: SchemaAuditReport::default(),
        report,
        boot_ms,
        setup_ms,
        probe_ms,
        cleanup_ms,
    })
}
