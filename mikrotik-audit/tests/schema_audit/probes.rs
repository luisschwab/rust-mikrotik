// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// Reuse one guest per release while checking every implemented menu contract.
#[tokio::test]
#[ignore = "Boots one local CHR per catalog release; run explicitly"]
async fn every_catalog_version_has_checked_menu_batch_operations() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(2).unwrap());
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        assert_eq!(batch.statistics.families.len(), MenuFamily::ALL.len());
        for family in MenuFamily::ALL {
            for operation in family.operations() {
                let command = if operation.starts_with('/') {
                    operation.into()
                } else {
                    format!("{}/{operation}", family.menu())
                };
                assert!(
                    report
                        .inventories
                        .iter()
                        .flat_map(|inventory| &inventory.commands)
                        .any(|entry| entry.command == command
                            && (entry.assertions > 0 || matches!(entry.exercise, CommandExercise::Unavailable(_)))),
                    "{}: missing operation {command}",
                    version.as_str()
                );
            }
            let print = format!("{}/print", family.menu());
            if report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .any(|entry| entry.command == print && matches!(entry.exercise, CommandExercise::Unavailable(_)))
            {
                continue;
            }
            for operation in ["add", "print", "get", "set", "remove"]
                .into_iter()
                .filter(|operation| family.operations().contains(operation))
            {
                let command = format!("{}/{operation}", family.menu());
                assert!(
                    report
                        .inventories
                        .iter()
                        .flat_map(|inventory| &inventory.commands)
                        .any(|entry| entry.command == command && entry.assertions > 0),
                    "{}: no checked {command}",
                    version.as_str()
                );
            }
        }
        for entry in report.inventories.iter().flat_map(|inventory| &inventory.commands) {
            assert!(
                entry.assertions > 0 || matches!(entry.exercise, CommandExercise::Unavailable(_)),
                "{}: unchecked {}: {:?}",
                version.as_str(),
                entry.command,
                entry.exercise
            );
            assert!(
                !matches!(entry.exercise, CommandExercise::Failed(_)),
                "{}: {} failed",
                version.as_str(),
                entry.command
            );
        }
    }
}

/// Populate dynamic generator statistics using only the owned virtual link.
#[tokio::test]
#[ignore = "Boots two local CHRs per catalog release; run explicitly"]
async fn supported_routeros_traffic_generator_statistics_are_typed() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = *version;
            if guest.name == "peer-client" && version.as_str().starts_with('7') {
                *guest = guest
                    .clone()
                    .with_traffic_generation(TrafficGenerationActivation::Enable);
            }
        }
        let version = version.as_str();
        let report = audit_traffic_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "RouterOS {version}: {}", report.format_problems());
        for section in ["port", "stream", "raw"] {
            let command = format!("/tool/traffic-generator/stats/{section}/print");
            assert!(
                report
                    .observations
                    .iter()
                    .any(|observation| observation.command == command && !observation.observed_fields.is_empty()),
                "RouterOS {version}: no typed statistics for {command}"
            );
        }
        for command in [
            "/tool/traffic-generator/quick",
            "/tool/traffic-generator/start",
            "/tool/traffic-generator/stop",
        ] {
            assert!(
                report
                    .inventories
                    .iter()
                    .flat_map(|inventory| &inventory.commands)
                    .any(|entry| entry.command == command && entry.assertions > 0),
                "RouterOS {version}: no runtime postcondition for {command}"
            );
        }
    }
}

/// Require real linked-peer throughput and active session rows on every release.
#[tokio::test]
#[ignore = "Boots two local CHRs sequentially for every catalog release; run explicitly"]
async fn supported_routeros_throughput_peers_complete_with_typed_sessions() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = *version;
        }
        let version = version.as_str();
        let report = audit_throughput_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "RouterOS {version}: {}", report.format_problems());
        for command in [
            "/tool/speed-test",
            "/tool/bandwidth-test",
            "/tool/bandwidth-server/session/print",
        ] {
            assert!(
                report
                    .observations
                    .iter()
                    .any(|observation| observation.command == command && !observation.observed_fields.is_empty()),
                "RouterOS {version}: no typed fields for {command}"
            );
            assert!(
                report
                    .inventories
                    .iter()
                    .flat_map(|inventory| &inventory.commands)
                    .any(|entry| entry.command == command && entry.assertions > 0),
                "RouterOS {version}: no verified completion for {command}"
            );
        }
    }
}
