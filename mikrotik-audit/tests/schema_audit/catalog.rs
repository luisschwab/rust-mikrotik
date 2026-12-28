// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// Cache flushing must evict actual remote answers and preserve persistent DNS state.
#[tokio::test]
#[ignore = "Boots an owned DNS pair for every catalog release"]
async fn every_catalog_version_evicts_and_recovers_owned_dns_answers() {
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/dns-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for device in &mut config.devices {
            device.version = *version;
        }
        let report = audit_dns_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        let flush = report
            .inventories
            .iter()
            .flat_map(|inventory| &inventory.commands)
            .find(|entry| entry.command == "/ip/dns/cache/flush")
            .unwrap();
        assert!(matches!(flush.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 8));
    }
}

/// Live associations must carry protected traffic and retire their original identities on control calls.
#[tokio::test]
#[ignore = "Boots an owned IKEv2 pair for every catalog release"]
async fn every_catalog_version_exercises_live_ipsec_controls() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/ipsec-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for device in &mut config.devices {
            device.version = *version;
        }
        let report = audit_ipsec_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        let commands = report
            .inventories
            .iter()
            .flat_map(|inventory| &inventory.commands)
            .collect::<Vec<_>>();
        for path in [
            "/ip/ipsec/active-peers/kill-connections",
            "/ip/ipsec/installed-sa/flush",
        ] {
            let entry = commands.iter().find(|entry| entry.command == path).unwrap();
            assert!(matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 8));
        }
        assert!(
            commands
                .iter()
                .all(|entry| entry.property_failures.is_empty() && entry.argument_failures.is_empty())
        );
    }
}

/// Require actual reordering and restoration on every release implementing each menu.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially for owned policy and BFD ordering"]
async fn every_catalog_version_restores_owned_policy_and_bfd_order() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap())
        .with_families([MenuFamily::IpsecPolicyOrdering, MenuFamily::BfdConfigurationOrdering]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for path in ["/ip/ipsec/policy/move", "/routing/bfd/configuration/move"] {
            let movement = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == path)
                .unwrap();
            if path == "/routing/bfd/configuration/move" && version.as_str().starts_with("6.") {
                assert!(matches!(movement.exercise, CommandExercise::Unavailable(_)));
            } else {
                assert!(matches!(movement.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 3));
                assert!(movement.verified_arguments.contains("numbers"));
                assert!(movement.verified_arguments.contains("destination"));
            }
        }
    }
}

/// Pin native clearing and peer preservation on isolated routing configuration rows.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially for BGP, BFD and IS-IS clearing"]
async fn every_catalog_version_preserves_owned_routing_clear_contracts() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([
        MenuFamily::BgpTemplateClearing,
        MenuFamily::BgpInstanceClearing,
        MenuFamily::BgpConnectionClearing,
        MenuFamily::BfdConfigurationOrdering,
        MenuFamily::IsisInstance,
    ]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for path in [
            "/routing/bgp/template/unset",
            "/routing/bgp/instance/unset",
            "/routing/bgp/connection/unset",
            "/routing/bfd/configuration/unset",
            "/routing/isis/instance/unset",
        ] {
            let clearing = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == path)
                .unwrap();
            if matches!(clearing.exercise, CommandExercise::Unavailable(_)) {
                continue;
            }
            assert!(matches!(clearing.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 3));
            assert!(clearing.verified_arguments.contains("numbers"));
            assert!(clearing.verified_arguments.contains("value-name"));
        }
    }
}

/// Clear software controller fields without claiming physical radio coverage.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially for software Wi-Fi controller clears"]
async fn every_catalog_version_preserves_wifi_controller_clear_contracts() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([
        MenuFamily::WifiAccessListClearing,
        MenuFamily::WifiProvisioningClearing,
        MenuFamily::WifiMultiPassphraseClearing,
    ]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for path in [
            "/interface/wifi/access-list/unset",
            "/interface/wifi/provisioning/unset",
            "/interface/wifi/security/multi-passphrase/unset",
        ] {
            let entry = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == path)
                .unwrap();
            if version.as_str().starts_with("6.") {
                assert!(matches!(entry.exercise, CommandExercise::Unavailable(_)));
            } else {
                assert!(matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 3));
                assert!(entry.verified_arguments.contains("numbers"));
                assert!(entry.verified_arguments.contains("value-name"));
            }
        }
    }
}

/// Preserve isolated `DHCPv6` peers and unattached Wi-Fi network profiles across catalog releases.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially for DHCPv6 identity and Wi-Fi beacon clearing"]
async fn every_catalog_version_preserves_client_identity_and_beacon_clears() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap())
        .with_families([MenuFamily::Ipv6DhcpClientClearing, MenuFamily::WifiNetworkClearing]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for path in ["/ipv6/dhcp-client/unset", "/interface/wifi/network/unset"] {
            let entry = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == path)
                .unwrap();
            let available = if path.starts_with("/interface/wifi/") {
                ["7.22", "7.23", "7.24", "7.25"]
                    .iter()
                    .any(|release| version.as_str().starts_with(release))
            } else {
                version.as_str().starts_with("7.")
            };
            if available {
                assert!(matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 3));
                assert!(entry.verified_arguments.contains("numbers"));
                assert!(entry.verified_arguments.contains("value-name"));
            } else {
                assert!(matches!(entry.exercise, CommandExercise::Unavailable(_)));
            }
        }
    }
}
