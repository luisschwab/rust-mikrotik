// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// A closed next-hop property grammar must preserve the entire populated native table.
#[tokio::test]
#[ignore = "Boots every v7 catalog CHR sequentially for the populated next-hop rejection contract"]
async fn every_v7_catalog_version_preserves_nexthops_after_rejected_unset() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let mut prior: SchemaAuditReport =
        serde_json::from_str(include_str!("../fixtures/chr-nexthop-unset-prior.json")).unwrap();
    for version in ROUTEROS_VERSIONS
        .iter()
        .filter(|version| version.as_str().starts_with("7."))
    {
        let mut config = template.clone();
        config.devices[0].version = *version;
        prior.inventories[0].router_os_version = version.as_str().into();
        let batch = audit_empty_unset_schema(&config, &prior, NonZeroUsize::new(1).unwrap())
            .await
            .unwrap();
        assert!(
            batch.report.is_clean(),
            "{}: {}",
            version.as_str(),
            batch.report.format_problems()
        );
        let entry = batch
            .report
            .inventories
            .iter()
            .flat_map(|inventory| &inventory.commands)
            .find(|entry| entry.command == "/routing/nexthop/unset")
            .unwrap();
        assert!(matches!(entry.exercise, CommandExercise::CheckedRejection { assertions } if assertions >= 4));
        assert!(entry.verified_arguments.is_empty());
    }
}

/// Native legacy clearing preserves disabled peers and only owned template associations.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially for seven legacy clearing contracts"]
async fn every_catalog_version_preserves_legacy_clear_contracts() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([
        MenuFamily::LegacyBgpPeerClearing,
        MenuFamily::LegacyRouteVrfClearing,
        MenuFamily::LegacyBgpVplsClearing,
        MenuFamily::LegacyCiscoBgpVplsClearing,
        MenuFamily::LegacyRoutingFilterClearing,
        MenuFamily::LegacyPrefixListClearing,
        MenuFamily::UpnpInterfaceClearing,
        MenuFamily::CapsManAccessListClearing,
        MenuFamily::CapsManInterfaceClearing,
        MenuFamily::TrafficRawPacketTemplate,
        MenuFamily::TrafficGeneratorStream,
    ]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for path in [
            "/routing/bgp/peer/unset",
            "/ip/route/vrf/unset",
            "/interface/vpls/bgp-vpls/unset",
            "/interface/vpls/cisco-bgp-vpls/unset",
            "/routing/filter/unset",
            "/routing/prefix-lists/unset",
            "/ip/upnp/interfaces/unset",
            "/caps-man/access-list/unset",
            "/caps-man/interface/unset",
            "/tool/traffic-generator/raw-packet-template/unset",
            "/tool/traffic-generator/stream/unset",
        ] {
            let entry = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == path)
                .unwrap();
            if version.as_str().starts_with("6.") {
                assert!(matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= 3));
                assert!(entry.verified_arguments.contains("numbers"));
                assert!(entry.verified_arguments.contains("value-name"));
            } else if path.starts_with("/tool/") || path.starts_with("/ip/upnp/") {
                assert!(matches!(entry.exercise, CommandExercise::CheckedRejection { assertions } if assertions >= 4));
            } else {
                assert!(matches!(entry.exercise, CommandExercise::Unavailable(_)));
            }
        }
    }
}

/// Audit legacy accepted no-op clearing and the newer exact closed-grammar rejection.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially with two private disabled bridge/tunnel parents"]
async fn every_catalog_version_preserves_static_hosts_after_unset() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([MenuFamily::BridgeHostClearing]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        assert!(
            batch.report.is_clean(),
            "{}: {}",
            version.as_str(),
            batch.report.format_problems()
        );
        let entries = &batch.report.inventories[0].commands;
        let unset = entries
            .iter()
            .find(|entry| entry.command == "/interface/bridge/host/unset")
            .unwrap();
        assert!(unset.verified_arguments.is_empty());
        if version.as_str().starts_with("6.") {
            assert!(matches!(unset.exercise, CommandExercise::CheckedNoOp { assertions } if assertions >= 10));
            let get = entries
                .iter()
                .find(|entry| entry.command == "/interface/bridge/host/get")
                .unwrap();
            assert!(get.verified_properties.contains("vid"));
            assert!(get.assertions >= 3);
            let set = entries
                .iter()
                .find(|entry| entry.command == "/interface/bridge/host/set")
                .unwrap();
            assert!(matches!(set.exercise, CommandExercise::ProbedMutation { assertions } if assertions > 0));
            assert!(set.verified_arguments.contains("vid"));
        } else {
            assert!(matches!(unset.exercise, CommandExercise::CheckedRejection { assertions } if assertions >= 4));
        }
    }
}

/// Clear route distance and change disabled state only on owned documentation destinations.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially, activating the legacy IPv6 package when needed"]
async fn every_catalog_version_preserves_ipv6_route_controls() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([MenuFamily::Ipv6RouteControls]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for (path, minimum) in [
            ("/ipv6/route/unset", 3),
            ("/ipv6/route/enable", 1),
            ("/ipv6/route/disable", 1),
        ] {
            let entry = report
                .inventories
                .iter()
                .flat_map(|inventory| &inventory.commands)
                .find(|entry| entry.command == path)
                .unwrap();
            assert!(matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions >= minimum));
            assert!(entry.verified_arguments.contains("numbers"));
            if path.ends_with("/unset") {
                assert!(entry.verified_arguments.contains("value-name"));
            }
        }
    }
}

/// Exercise client/profile clearing on each release without touching the management DHCP client.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially for DHCP-client and hotspot-profile unset contracts"]
async fn every_catalog_version_preserves_client_profile_unset_contracts() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap())
        .with_families([MenuFamily::DhcpClient, MenuFamily::HotspotUserProfile]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        let commands = report
            .inventories
            .iter()
            .flat_map(|inventory| &inventory.commands)
            .map(|entry| (entry.command.as_str(), entry))
            .collect::<BTreeMap<_, _>>();
        let client = commands["/ip/dhcp-client/unset"];
        if version.as_str().starts_with("6.") {
            assert!(matches!(client.exercise, CommandExercise::CheckedNoOp { .. }));
        } else {
            assert!(matches!(client.exercise, CommandExercise::CheckedRejection { .. }));
        }
        assert!(client.assertions > 0);
        assert!(client.verified_arguments.is_empty());
        let profile = commands["/ip/hotspot/user/profile/unset"];
        assert!(matches!(profile.exercise, CommandExercise::ProbedMutation { .. }));
        assert!(profile.assertions > 0);
    }
}

/// Pin release-local clearing and ignored-command behavior, including optional v6 IPv6 activation.
#[tokio::test]
#[ignore = "Boots each catalog CHR sequentially and verifies owned DHCP/ND unset contracts"]
async fn every_catalog_version_preserves_verified_dhcp_nd_unset_contracts() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([
        MenuFamily::DhcpLease,
        MenuFamily::DhcpRelay,
        MenuFamily::Ipv6Nd,
    ]);
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let batch = audit_menu_batch_schema(&config, None, &options).await.unwrap();
        let report = &batch.report;
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        let commands = report
            .inventories
            .iter()
            .flat_map(|inventory| &inventory.commands)
            .map(|entry| (entry.command.as_str(), entry))
            .collect::<BTreeMap<_, _>>();
        let legacy = version.as_str().starts_with("6.");
        let lease = commands["/ip/dhcp-server/lease/unset"];
        assert!(lease.assertions > 0);
        if legacy {
            assert!(matches!(lease.exercise, CommandExercise::CheckedNoOp { .. }));
            assert!(lease.verified_arguments.is_empty());
        } else {
            assert!(matches!(lease.exercise, CommandExercise::ProbedMutation { .. }));
        }
        let relay = commands["/ip/dhcp-relay/unset"];
        assert!(relay.assertions > 0);
        assert!(if legacy {
            matches!(relay.exercise, CommandExercise::ProbedMutation { .. })
        } else {
            matches!(relay.exercise, CommandExercise::CheckedRejection { .. })
        });
        let comment = commands["/ipv6/nd/comment"];
        assert!(matches!(comment.exercise, CommandExercise::CheckedNoOp { .. }));
        assert!(comment.assertions > 0);
        assert!(comment.verified_arguments.is_empty());
        let nd = commands["/ipv6/nd/unset"];
        if ["7.23", "7.24", "7.25"]
            .iter()
            .any(|release| version.as_str().starts_with(release))
        {
            assert!(matches!(nd.exercise, CommandExercise::ProbedMutation { .. }));
        } else {
            assert!(matches!(nd.exercise, CommandExercise::Unavailable(_)));
        }
    }
}
