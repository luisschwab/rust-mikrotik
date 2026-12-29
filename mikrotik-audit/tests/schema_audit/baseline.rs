// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// Audit every supported version plus representative configured endpoint rows.
#[tokio::test]
#[ignore = "Boots the config-stress and every-version CHR scenarios in QEMU"]
async fn supported_routeros_response_fields_match_baseline() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let scenarios = workspace.join("mikrotik-qemu-runner/scenarios");
    let mut report = audit_scenario_schema(scenarios.join("config-stress.toml"))
        .await
        .expect("config-stress schema audit should complete");
    report.merge(
        audit_scenario_schema(scenarios.join("version-stress-test.toml"))
            .await
            .expect("version-stress schema audit should complete"),
    );

    assert!(
        report.is_clean(),
        "RouterOS response schema problems:\n{}",
        report.format_problems()
    );

    // The v6 serial walk previously left configured DHCP pools absent before
    // API mutation probing, even though the earlier typed snapshot was clean.
    for inventory in &report.inventories {
        if !inventory.router_os_version.starts_with("6.") {
            continue;
        }
        let pool = inventory
            .commands
            .iter()
            .find(|entry| entry.command == "/ip/pool/print")
            .expect("v6 inventory should contain /ip/pool/print");
        assert!(
            matches!(&pool.exercise, CommandExercise::Read { rows } if *rows > 0),
            "RouterOS {} on {} lost its configured IP pool during discovery",
            inventory.router_os_version,
            inventory.router,
        );
    }

    let expected = serde_json::from_str::<SchemaFieldBaseline>(include_str!("../fixtures/routeros-fields.json"))
        .expect("field baseline should parse");
    let actual = report.field_baseline();
    assert!(
        expected.contains_observations(&actual),
        "RouterOS response-field baseline changed"
    );
}

#[test]
fn checked_in_routeros_field_baseline_is_well_formed() {
    let baseline = serde_json::from_str::<SchemaFieldBaseline>(include_str!("../fixtures/routeros-fields.json"))
        .expect("field baseline should parse");
    assert_eq!(baseline.format, 2);
    let observed_versions = baseline
        .observations
        .iter()
        .map(|observation| observation.router_os_version.as_str())
        .collect::<BTreeSet<_>>();
    let catalog_versions = ROUTEROS_VERSIONS
        .iter()
        .map(|version| version.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(observed_versions, catalog_versions);
}

#[test]
fn checked_in_routeros_command_baseline_covers_every_catalog_version() {
    let baseline = serde_json::from_str::<CommandEvidenceBaseline>(include_str!("../fixtures/routeros-commands.json"))
        .expect("command evidence baseline should parse");
    assert_eq!(baseline.format, 4);
    assert!(baseline.entries.iter().all(|entry| {
        entry.command.starts_with('/')
            && entry.verified_properties.is_subset(&entry.returned_properties)
            && entry
                .verified_arguments
                .iter()
                .all(|argument| !is_sensitive_key(argument))
            && (!entry.kinds.is_empty() || !entry.returned_properties.is_empty())
    }));
    assert!(baseline.entries.windows(2).all(|pair| {
        (&pair[0].router_os_version, &pair[0].command) < (&pair[1].router_os_version, &pair[1].command)
    }));
    let observed_versions = baseline
        .entries
        .iter()
        .map(|entry| entry.router_os_version.as_str())
        .collect::<BTreeSet<_>>();
    let catalog_versions = ROUTEROS_VERSIONS
        .iter()
        .map(|version| version.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(observed_versions, catalog_versions);

    for version in catalog_versions {
        let traffic = baseline
            .entries
            .iter()
            .find(|entry| entry.router_os_version == version && entry.command == "/interface/monitor-traffic")
            .unwrap_or_else(|| panic!("RouterOS {version} lacks interface traffic evidence"));
        assert!(
            traffic.kinds.contains(&CommandEvidenceKind::MonitorSample),
            "RouterOS {version} did not sample interface traffic"
        );
        let active = baseline
            .entries
            .iter()
            .find(|entry| entry.router_os_version == version && entry.command == "/user/active/get")
            .unwrap_or_else(|| panic!("RouterOS {version} lacks active-user getter evidence"));
        for property in ["address", "group", "name", "radius", "via", "when"] {
            assert!(
                active.verified_properties.contains(property),
                "RouterOS {version} did not verify active-user {property}"
            );
        }
        let getter = baseline
            .entries
            .iter()
            .find(|entry| entry.router_os_version == version && entry.command == "/interface/bridge/filter/get")
            .unwrap_or_else(|| panic!("RouterOS {version} lacks bridge-filter getter evidence"));
        for property in ["chain", "action", "disabled", "comment"] {
            assert!(
                getter.verified_properties.contains(property),
                "RouterOS {version} did not verify bridge-filter {property}"
            );
        }
    }
}
