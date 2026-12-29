// SPDX-License-Identifier: MIT OR Apache-2.0

//! Focused lifecycle audits avoid rerunning the complete command matrix.

use std::path::Path;

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::ScenarioConfig;

use super::SchemaAuditReport;
use super::SchemaTargetFailure;
use super::inventory::CommandExercise;
use super::inventory::CommandInventory;
use super::inventory::CommandOrigin;
use super::inventory::DiscoveryStatus;
use super::inventory::FixtureRequirement;
use super::inventory::empty_coverage;
use super::inventory::probe_lifecycle;
use crate::Result;

/// Each fresh guest is independently owned and cleaned up after its final transition.
pub(super) async fn audit_scenario(path: &Path) -> Result<SchemaAuditReport> {
    let scenario = ScenarioConfig::read(path)?;
    let mut report = SchemaAuditReport::default();
    for mut config in scenario.devices {
        config.bootstrap.clear();
        config.allow_software_emulation = scenario.allow_software_emulation;
        let version = config.version.as_str();
        let mut inventory = CommandInventory {
            router: config.name.clone(),
            router_os_version: version.to_owned(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: Vec::new(),
            commands: ["/system/reboot", "/system/reset-configuration", "/system/shutdown"]
                .into_iter()
                .map(|command| empty_coverage(command.to_owned(), CommandOrigin::Candidate))
                .collect(),
        };
        while pending_commands(&inventory) > 0 {
            let mut guest = match MikrotikD::spawn(&config).await {
                Ok(guest) => guest,
                Err(error) => {
                    report.target_failures.push(SchemaTargetFailure {
                        router_os_version: version.to_owned(),
                        router: config.name.clone(),
                        message: format!("lifecycle guest startup failed: {error}"),
                    });
                    break;
                }
            };
            // A failed transition invalidates its guest. Recreate the guest
            // before exercising commands that remain unattempted.
            probe_lifecycle(&mut guest, &mut inventory).await;
        }
        for entry in &inventory.commands {
            if let CommandExercise::Failed(error) = &entry.exercise {
                report.target_failures.push(SchemaTargetFailure {
                    router_os_version: version.to_owned(),
                    router: config.name.clone(),
                    message: format!("lifecycle {} failed: {}", error.command, error.message),
                });
            }
        }
        report.inventories.push(inventory);
    }
    Ok(report)
}

/// Failed commands retain their evidence and are never retried as fresh probes.
fn pending_commands(inventory: &CommandInventory) -> usize {
    inventory
        .commands
        .iter()
        .filter(|entry| {
            matches!(
                entry.exercise,
                CommandExercise::NeedsFixture(FixtureRequirement::Lifecycle)
            )
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::inventory::CommandFailure;
    use crate::schema_audit::inventory::CommandFailureKind;

    #[test]
    fn failed_transition_leaves_other_commands_eligible_on_a_fresh_guest() {
        let mut inventory = CommandInventory {
            router: "fixture".to_owned(),
            router_os_version: "6.49.22".to_owned(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: Vec::new(),
            commands: ["/system/reboot", "/system/reset-configuration", "/system/shutdown"]
                .into_iter()
                .map(|command| empty_coverage(command.to_owned(), CommandOrigin::Candidate))
                .collect(),
        };
        assert_eq!(pending_commands(&inventory), 3);
        let failed = CommandExercise::Failed(CommandFailure {
            command: "/system/reboot".to_owned(),
            kind: CommandFailureKind::ValueMismatch,
            message: "marker disappeared".to_owned(),
        });
        inventory.commands[0].exercise = failed.clone();
        assert_eq!(pending_commands(&inventory), 2);
        inventory.commands[1].exercise = CommandExercise::ProbedMutation { assertions: 6 };
        assert_eq!(pending_commands(&inventory), 1);
        inventory.commands[2].exercise = CommandExercise::ProbedMutation { assertions: 1 };
        assert_eq!(pending_commands(&inventory), 0);
        assert_eq!(inventory.commands[0].exercise, failed);
    }
}
