// SPDX-License-Identifier: MIT OR Apache-2.0

//! Regression contracts for system controls on fresh disposable catalog guests.

use std::path::PathBuf;

use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_audit::schema_audit::system_controls::audit_ssh_host_key_schema;
use mikrotik_audit::schema_audit::system_controls::audit_system_control_schema;
use mikrotik_audit::schema_audit::system_controls::audit_user_key_schema;
use mikrotik_audit::schema_audit::system_controls::audit_wireguard_exchange_schema;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use mikrotik_qemu_runner::ScenarioConfig;

/// These controls must reject shared or bootstrapped topology before starting QEMU.
#[tokio::test]
async fn system_controls_require_one_fresh_owned_guest() {
    let mut config = template();
    config.devices.clear();
    assert!(audit_system_control_schema(&config).await.is_err());
    let mut config = template();
    config.devices.push(config.devices[0].clone());
    assert!(audit_system_control_schema(&config).await.is_err());
}

/// Preserve actual authentication, configuration restoration and free-license identity assertions.
#[tokio::test]
#[ignore = "Boots and restores one disposable local CHR per catalog release; run explicitly"]
async fn every_catalog_version_has_checked_system_controls() {
    let template = template();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let report = Box::pin(audit_system_control_schema(&config)).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for (command, arguments) in [
            (
                "/password",
                &["old-password", "new-password", "confirm-new-password"][..],
            ),
            ("/system/backup/save", &["name", "password"][..]),
            ("/system/backup/load", &["name", "password"][..]),
            ("/system/license/generate-new-id", &[][..]),
        ] {
            let entry = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == command)
                .unwrap_or_else(|| panic!("{}: missing {command}", version.as_str()));
            assert!(
                matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions > 0),
                "{}: unchecked {command}: {:?}",
                version.as_str(),
                entry.exercise
            );
            for argument in arguments {
                assert!(
                    entry.verified_arguments.contains(*argument),
                    "{}: unchecked {command} argument {argument}",
                    version.as_str()
                );
            }
        }
    }
}

/// Keep the regression and audit CLI on the same isolated software topology.
fn template() -> ScenarioConfig {
    ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap()
}

/// Every release must prove changes to both key halves and exact RSA import restoration.
#[tokio::test]
#[ignore = "Boots one local disposable CHR per catalog release for API-only host-key contracts"]
async fn every_catalog_version_has_checked_ssh_host_keys() {
    let template = template();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let report = Box::pin(audit_ssh_host_key_schema(&config)).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for command in [
            "/ip/ssh/export-host-key",
            "/ip/ssh/regenerate-host-key",
            "/ip/ssh/import-host-key",
        ] {
            let entry = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == command)
                .unwrap_or_else(|| panic!("{}: missing {command}", version.as_str()));
            assert!(
                matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions > 0),
                "{}: unchecked {command}: {:?}",
                version.as_str(),
                entry.exercise
            );
        }
    }
}

/// Each catalog release must preserve both independent owners and restore key inventories.
#[tokio::test]
#[ignore = "Boots one local disposable CHR per catalog release for owned user-key contracts"]
async fn every_catalog_version_has_checked_user_keys() {
    let template = template();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let report = Box::pin(audit_user_key_schema(&config)).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        let expiry = report
            .inventories
            .iter()
            .flat_map(|inventory| &inventory.commands)
            .find(|entry| entry.command == "/user/expire-password")
            .unwrap();
        assert!(matches!(expiry.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 3));
        assert!(expiry.verified_arguments.contains("numbers"));
        for menu in ["/user/ssh-keys", "/user/ssh-keys/private"] {
            for operation in ["import", "remove"] {
                let command = format!("{menu}/{operation}");
                let entry = report
                    .inventories
                    .iter()
                    .flat_map(|inventory| &inventory.commands)
                    .find(|entry| entry.command == command)
                    .unwrap();
                assert!(
                    matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions > 0),
                    "{}: unchecked {command}: {:?}",
                    version.as_str(),
                    entry.exercise
                );
            }
        }
    }
}

/// Native imports and private exports must preserve distinct configurations and full baselines.
#[tokio::test]
#[ignore = "Boots one local disposable CHR per catalog release for private WireGuard exchange"]
async fn every_catalog_version_has_checked_wireguard_exchange() {
    let template = template();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let report = Box::pin(audit_wireguard_exchange_schema(&config)).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for command in ["/interface/wireguard/wg-import", "/interface/wireguard/wg-export"] {
            let entry = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == command)
                .unwrap();
            if version.as_str().starts_with("6.") {
                assert!(
                    matches!(entry.exercise, CommandExercise::Unavailable(_)),
                    "{}: {command}",
                    version.as_str()
                );
            } else {
                assert!(
                    matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 5),
                    "{}: unchecked {command}: {:?}",
                    version.as_str(),
                    entry.exercise
                );
            }
        }
    }
}
