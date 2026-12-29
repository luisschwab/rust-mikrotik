// SPDX-License-Identifier: MIT OR Apache-2.0

use core::future::pending;

use mikrotik_qemu_runner::ResponseExpectation;
use mikrotik_qemu_runner::RouterCommand;
use mikrotik_types::target::Credentials;
use tokio::net::TcpListener;

use super::*;
use crate::schema_audit::SchemaObservation;
use crate::schema_audit::test_router::Exchange;
use crate::schema_audit::test_router::Router;

#[tokio::test]
async fn probe_reconnect_budget_bounds_an_unresponsive_login() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
        pending::<()>().await;
    });
    let target = DeviceTarget::new(address, Credentials::new("admin", None));
    let result = timeout(
        Duration::from_millis(500),
        connect_probe_client(&target, Duration::from_millis(20)),
    )
    .await;
    server.abort();
    let error = result.expect("probe login must respect its retry budget").unwrap_err();
    let recorded = failure("/routing/filter/rule/print", &error);
    assert_eq!(recorded.command, "/routing/filter/rule/print");
}

#[test]
fn mode_update_evidence_requires_an_actual_confirmed_request() {
    let mut inventory = CommandInventory {
        router: "owned".to_owned(),
        router_os_version: "7.24.5".to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: Vec::new(),
    };
    attach_traffic_generation_activation(&mut inventory, false);
    assert!(inventory.commands.is_empty());
    attach_traffic_generation_activation(&mut inventory, true);
    let entry = &inventory.commands[0];
    assert_eq!(entry.command, "/system/device-mode/update");
    assert_eq!(entry.bootstrap_calls, 1);
    assert_eq!(entry.assertions, 1);
    assert!(entry.verified_arguments.contains("traffic-gen"));
    assert!(entry.observed_fields.is_empty());
    assert_eq!(entry.exercise, CommandExercise::Bootstrap { calls: 1 });
}

#[test]
fn missing_directory_proves_only_untested_candidate_children_unavailable() {
    let mut commands = BTreeMap::new();
    let mut print = empty_coverage("/interface/veth/print".to_owned(), CommandOrigin::Candidate);
    print.exercise = CommandExercise::Unavailable(CommandFailure {
        command: print.command.clone(),
        kind: CommandFailureKind::Unsupported,
        message: "no such command or directory (veth)".to_owned(),
    });
    commands.insert(print.command.clone(), print);
    for (path, origin, requirement) in [
        (
            "/interface/veth/add",
            CommandOrigin::Candidate,
            FixtureRequirement::Configuration,
        ),
        (
            "/interface/veth/get",
            CommandOrigin::Candidate,
            FixtureRequirement::PopulatedRow,
        ),
        (
            "/interface/veth/scan",
            CommandOrigin::Candidate,
            FixtureRequirement::Hardware,
        ),
        (
            "/interface/veth/remove",
            CommandOrigin::Discovered,
            FixtureRequirement::Configuration,
        ),
    ] {
        let mut entry = empty_coverage(path.to_owned(), origin);
        entry.exercise = CommandExercise::NeedsFixture(requirement);
        commands.insert(path.to_owned(), entry);
    }
    classify_missing_directory_candidates(&mut commands);
    for path in ["/interface/veth/add", "/interface/veth/get"] {
        let entry = &commands[path];
        assert!(matches!(entry.exercise, CommandExercise::Unavailable(_)));
    }
    for path in ["/interface/veth/scan", "/interface/veth/remove"] {
        let entry = &commands[path];
        assert!(matches!(entry.exercise, CommandExercise::NeedsFixture(_)));
    }
}

#[test]
fn non_print_fixture_models_retain_only_matching_version_evidence() {
    let mut entry = empty_coverage("/system/check-installation".to_owned(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::Bootstrap { calls: 1 };
    let report = SchemaAuditReport {
        observations: vec![SchemaObservation {
            router_os_version: "6.49.22".to_owned(),
            command: entry.command.clone(),
            model: "InstallationCheckProgress".to_owned(),
            observed_fields: BTreeSet::from(["status".to_owned()]),
            ignored_fields: BTreeSet::new(),
            modeled_fields: BTreeSet::from([".section".to_owned(), "status".to_owned()]),
        }],
        ..SchemaAuditReport::default()
    };
    attach_fixture_observation(&mut entry, &report, "7.24.5");
    assert!(entry.model.is_none());
    attach_fixture_observation(&mut entry, &report, "6.49.22");
    assert_eq!(entry.model.as_deref(), Some("InstallationCheckProgress"));
    assert_eq!(entry.observed_fields, BTreeSet::from(["status".to_owned()]));
    assert_eq!(entry.unobserved_model_fields, BTreeSet::from([".section".to_owned()]));
    assert_eq!(entry.exercise, CommandExercise::Bootstrap { calls: 1 });
}

#[test]
fn fixture_only_inventory_retains_executed_setup_without_inventing_candidate_evidence() {
    let assertion = ResponseExpectation {
        select: BTreeMap::new(),
        count: 1,
        at_least: false,
        within_seconds: 0,
        fields: Vec::new(),
        absent_fields: Vec::new(),
        values: BTreeMap::new(),
        different_values: BTreeMap::new(),
        positive_fields: Vec::new(),
    };
    let config = MikrotikDConfig::new("fixture")
        .with_bootstrap(RouterCommand::new("/interface/dot1x/server/add"))
        .with_bootstrap(RouterCommand::new("/interface/dot1x/server/print").with_expectation(assertion))
        .with_bootstrap(RouterCommand::new("/interface/vpls/print"));
    let commands = executed_fixture_commands(&config);
    assert_eq!(commands.len(), 2);
    assert_eq!(
        commands["/interface/dot1x/server/add"].exercise,
        CommandExercise::Bootstrap { calls: 1 }
    );
    assert!(!commands.contains_key("/interface/dot1x/server/remove"));
    assert!(!commands.contains_key("/interface/vpls/print"));
    let print = commands.get("/interface/dot1x/server/print").unwrap();
    assert_eq!(print.assertions, 1);
    assert_eq!(print.bootstrap_calls, 1);
}

#[test]
fn reused_command_tree_keeps_syntax_but_drops_prior_execution_evidence() {
    let mut discovered = empty_coverage("/routing/rip/network/print".to_owned(), CommandOrigin::Discovered);
    discovered.arguments.insert("as-value".to_owned());
    discovered.readable_properties.insert("network".to_owned());
    discovered.unsettable_properties.insert("comment".to_owned());
    discovered.observed_fields.insert("network".to_owned());
    discovered.returned_properties.insert("network".to_owned());
    discovered.exercise = CommandExercise::Read { rows: 1 };
    let candidate = empty_coverage("/borrowed/print".to_owned(), CommandOrigin::Candidate);
    let cached = CommandInventory {
        router: "old".to_owned(),
        router_os_version: "6.49.22".to_owned(),
        discovery: DiscoveryStatus::Complete,
        discovery_failures: Vec::new(),
        commands: vec![discovered, candidate],
    };
    let fresh = reuse_discovered_tree(&MikrotikDConfig::new("fresh"), &cached);
    assert_eq!(fresh.router, "fresh");
    assert_eq!(fresh.discovery, DiscoveryStatus::Reused);
    assert_eq!(fresh.commands.len(), 2);
    let entry = &fresh.commands[0];
    assert!(entry.arguments.contains("as-value"));
    assert!(entry.readable_properties.contains("network"));
    assert!(entry.unsettable_properties.contains("comment"));
    assert!(entry.observed_fields.is_empty());
    assert!(entry.returned_properties.is_empty());
    assert!(matches!(entry.exercise, CommandExercise::NeedsFixture(_)));
    assert_eq!(fresh.commands[1].origin, CommandOrigin::Candidate);
}

#[test]
fn serial_metadata_keeps_pre_discovery_row_evidence() {
    let mut early = empty_coverage("/radius/print".to_owned(), CommandOrigin::Candidate);
    early.exercise = CommandExercise::Read { rows: 1 };
    early.observed_fields.insert("address".to_owned());
    let mut early_mutation = empty_coverage("/radius/disable".to_owned(), CommandOrigin::Candidate);
    early_mutation.exercise = CommandExercise::ProbedMutation { assertions: 1 };
    let before = CommandInventory {
        router: "R24".to_owned(),
        router_os_version: "6.49.21".to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: vec![early, early_mutation],
    };
    let mut late = empty_coverage("/radius/print".to_owned(), CommandOrigin::Discovered);
    late.exercise = CommandExercise::Read { rows: 0 };
    late.arguments.insert("without-paging".to_owned());
    let mut late_mutation = empty_coverage("/radius/disable".to_owned(), CommandOrigin::Discovered);
    late_mutation.exercise = CommandExercise::Failed(CommandFailure {
        command: "/radius/disable".to_owned(),
        kind: CommandFailureKind::Trap,
        message: "the fixture row vanished".to_owned(),
    });
    let after = CommandInventory {
        router: "R24".to_owned(),
        router_os_version: "6.49.21".to_owned(),
        discovery: DiscoveryStatus::Complete,
        discovery_failures: Vec::new(),
        commands: vec![late, late_mutation],
    };
    let merged = merge_pre_discovery_evidence(before, after);
    assert_eq!(merged.discovery, DiscoveryStatus::Complete);
    let print = merged
        .commands
        .iter()
        .find(|entry| entry.command == "/radius/print")
        .unwrap();
    assert_eq!(print.origin, CommandOrigin::Discovered);
    assert_eq!(print.exercise, CommandExercise::Read { rows: 1 });
    assert!(print.observed_fields.contains("address"));
    assert!(print.arguments.contains("without-paging"));
    let disable = merged
        .commands
        .iter()
        .find(|entry| entry.command == "/radius/disable")
        .unwrap();
    assert_eq!(disable.exercise, CommandExercise::ProbedMutation { assertions: 1 });
}

#[test]
fn pre_discovery_reads_drifting_and_configured_menus_first() {
    let configured = BTreeSet::from(["/ip/pool/print".to_owned()]);
    assert_eq!(print_priority("/radius/print", &configured), 0);
    assert_eq!(print_priority("/ip/hotspot/print", &configured), 0);
    assert_eq!(print_priority("/ip/pool/print", &configured), 1);
    assert_eq!(print_priority("/system/resource/print", &configured), 2);
}

#[test]
fn verified_removal_explains_an_early_row_count_change() {
    let mut remove = empty_coverage("/radius/remove".to_owned(), CommandOrigin::Candidate);
    remove.exercise = CommandExercise::ProbedMutation { assertions: 1 };
    let mut inventory = CommandInventory {
        router: "R24".to_owned(),
        router_os_version: "6.49.21".to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: vec![remove],
    };
    assert!(deliberately_removed(&inventory, "/radius/print"));
    assert!(!deliberately_removed(&inventory, "/ip/hotspot/print"));
    inventory.commands[0].exercise = CommandExercise::Failed(CommandFailure {
        command: "/radius/remove".to_owned(),
        kind: CommandFailureKind::Trap,
        message: "remove failed".to_owned(),
    });
    assert!(!deliberately_removed(&inventory, "/radius/print"));
}

#[test]
fn configured_add_yields_a_pre_discovery_remove_candidate() {
    assert_eq!(inferred_remove_path("/radius/add"), Some("/radius/remove".to_owned()));
    assert_eq!(
        inferred_remove_path("/ip/hotspot/add"),
        Some("/ip/hotspot/remove".to_owned())
    );
    assert_eq!(inferred_remove_path("/radius/print"), None);
}

#[test]
fn serial_discovery_detects_configured_rows_lost_outside_ip_pools() {
    let before = ConfigRowCounts {
        pools: Some(3),
        radius: Some(1),
        hotspots: Some(1),
    };
    assert!(changed_configured_row_counts(before, before).is_empty());
    let after = ConfigRowCounts {
        pools: Some(3),
        radius: Some(0),
        hotspots: None,
    };
    assert_eq!(
        changed_configured_row_counts(before, after),
        ["/radius/print", "/ip/hotspot/print"]
    );
}

#[test]
fn wireless_alignment_monitor_is_a_chr_hardware_gap() {
    assert_eq!(
        fixture_requirement("/interface/wireless/align/monitor"),
        FixtureRequirement::Hardware
    );
    assert_eq!(
        fixture_requirement("/interface/ethernet/monitor"),
        FixtureRequirement::InteractiveOrStreaming
    );
}

#[test]
fn physical_peripheral_commands_are_hardware_gaps_but_profiles_are_not() {
    for path in [
        "/interface/ethernet/switch/port/set",
        "/interface/wifi/registration-table/get",
        "/interface/lte/esim/provision",
        "/interface/lte/at-chat",
        "/interface/wifi/radio/provision",
        "/interface/wireless/registration-table/get",
        "/interface/wireless/align/monitor",
        "/system/leds/add",
        "/system/routerboard/mode-button/set",
        "/system/routerboard/bios/get",
        "/system/routerboard/usb/power-reset",
        "/system/health/settings/detect-fans",
    ] {
        assert_eq!(fixture_requirement(path), FixtureRequirement::Hardware, "{path}");
    }
    assert_eq!(
        fixture_requirement("/interface/lte/apn/add"),
        FixtureRequirement::Configuration
    );
    assert_eq!(
        fixture_requirement("/interface/lte/settings/set"),
        FixtureRequirement::Configuration
    );
    assert_eq!(
        fixture_requirement("/interface/wifi/configuration/add"),
        FixtureRequirement::Configuration
    );
    assert_eq!(
        fixture_requirement("/interface/wifi/radio/settings/set"),
        FixtureRequirement::Configuration
    );
    assert_eq!(
        fixture_requirement("/interface/wireless/align/get"),
        FixtureRequirement::Arguments
    );
    for path in [
        "/interface/ethernet/switch/find",
        "/interface/lte/export",
        "/interface/wifi/radio/print",
        "/system/routerboard/mode-button/print",
    ] {
        assert_eq!(fixture_requirement(path), FixtureRequirement::Arguments, "{path}");
    }
    assert_eq!(
        fixture_requirement("/system/leds/settings/get"),
        FixtureRequirement::Arguments
    );
    assert_eq!(
        fixture_requirement("/system/leds/settings/set"),
        FixtureRequirement::Configuration
    );
}

#[test]
fn terminal_edit_is_not_a_binary_api_fixture_gap() {
    for command in ["/system/note/edit", "/interface/bridge/filter/edit"] {
        let entry = empty_coverage(command.to_owned(), CommandOrigin::Discovered);
        assert_eq!(entry.exercise, CommandExercise::ConsoleOnly);
    }
    let set = empty_coverage("/system/note/set".to_owned(), CommandOrigin::Discovered);
    assert_eq!(
        set.exercise,
        CommandExercise::NeedsFixture(FixtureRequirement::Configuration)
    );
}

#[test]
fn probes_preserve_empty_and_failed_outcomes_without_serializing_values() {
    let mut entry = empty_coverage("/user/print".to_owned(), CommandOrigin::Discovered);
    entry.bootstrap_calls = 3;
    entry.assertions = 2;
    entry.modeled_fields = BTreeSet::from(["name".to_owned(), "comment".to_owned()]);
    entry.readable_properties = BTreeSet::from(["name".to_owned(), "future-field".to_owned()]);
    record_read(
        &mut entry,
        Ok(vec![Row::from([("name".to_owned(), "sensitive-value".to_owned())])]),
    );
    assert_eq!(entry.exercise, CommandExercise::Read { rows: 1 });
    assert_eq!(entry.observed_fields, BTreeSet::from(["name".to_owned()]));
    assert_eq!(entry.unmodeled_properties, BTreeSet::from(["future-field".to_owned()]));
    assert_eq!(entry.unobserved_model_fields, BTreeSet::from(["comment".to_owned()]));
    assert!(!serde_json::to_string(&entry).unwrap().contains("sensitive-value"));
    record_read(&mut entry, Ok(Vec::new()));
    assert_eq!(entry.exercise, CommandExercise::Read { rows: 0 });
    assert_eq!(entry.assertions, 2);
    assert_eq!(entry.bootstrap_calls, 3);
    assert!(entry.observed_fields.is_empty());
    let unavailable = ClientError::UnsupportedCommand {
        command: entry.command.clone(),
        message: "no such command".to_owned(),
    };
    record_read(&mut entry, Err(failure("/user/print", &unavailable)));
    assert!(matches!(
        entry.exercise,
        CommandExercise::Failed(CommandFailure {
            kind: CommandFailureKind::Unsupported,
            ..
        })
    ));
    let mut candidate = empty_coverage("/future/print".to_owned(), CommandOrigin::Candidate);
    record_read(&mut candidate, Err(failure("/future/print", &unavailable)));
    assert!(matches!(
        candidate.exercise,
        CommandExercise::Unavailable(CommandFailure {
            kind: CommandFailureKind::Unsupported,
            ..
        })
    ));
}

#[test]
fn discovered_recursive_print_requires_explicit_binary_api_rejection() {
    let mut entry = empty_coverage("/ip/recursive-print".to_owned(), CommandOrigin::Discovered);
    let path = entry.command.clone();
    record_read(
        &mut entry,
        Err(CommandFailure {
            command: path,
            kind: CommandFailureKind::Unsupported,
            message: "no such command or directory (recursive-print)".to_owned(),
        }),
    );
    assert!(matches!(entry.exercise, CommandExercise::Unavailable(_)));

    let mut other = empty_coverage("/ip/export".to_owned(), CommandOrigin::Discovered);
    let path = other.command.clone();
    record_read(
        &mut other,
        Err(CommandFailure {
            command: path,
            kind: CommandFailureKind::Unsupported,
            message: "no such command".to_owned(),
        }),
    );
    assert!(matches!(other.exercise, CommandExercise::Failed(_)));
}

#[test]
fn chr_button_menus_are_recorded_as_hardware_unavailable() {
    let mut entry = empty_coverage(
        "/system/routerboard/mode-button/print".to_owned(),
        CommandOrigin::Discovered,
    );
    record_read(
        &mut entry,
        Err(CommandFailure {
            command: "/system/routerboard/mode-button/print".to_owned(),
            kind: CommandFailureKind::Trap,
            message: "error - contact MikroTik support and send a supout file (2)".to_owned(),
        }),
    );
    assert!(matches!(entry.exercise, CommandExercise::Unavailable(_)));
}

#[test]
fn root_find_uses_version_appropriate_string_operands() {
    assert_eq!(finite_read_attributes("/find", CommandOrigin::Candidate), Some(&[][..]));
    assert_eq!(
        finite_read_attributes("/find", CommandOrigin::Discovered),
        Some(&[("in", Some("audit")), ("key", Some("dit"))][..])
    );
    assert_eq!(
        finite_read_attributes("/ip/address/find", CommandOrigin::Discovered),
        Some(&[][..])
    );
    assert_eq!(
        finite_read_attributes("/ip/address/export", CommandOrigin::Discovered),
        Some(&[][..])
    );
    assert_eq!(
        finite_read_attributes("/ip/recursive-print", CommandOrigin::Discovered),
        Some(&[][..])
    );
}

#[test]
fn chr_cloud_service_trap_is_reported_as_unavailable() {
    let mut entry = empty_coverage("/system/backup/cloud/print".to_owned(), CommandOrigin::Discovered);
    record_read(
        &mut entry,
        Err(CommandFailure {
            command: "/system/backup/cloud/print".to_owned(),
            kind: CommandFailureKind::Trap,
            message: "Cloud services not supported on CHR free license".to_owned(),
        }),
    );
    assert!(matches!(entry.exercise, CommandExercise::Unavailable(_)));
}

#[test]
fn get_samples_include_optional_properties_from_later_rows_without_persisting_values() {
    let rows = vec![
        Row::from([
            (".id".to_owned(), "*1".to_owned()),
            ("name".to_owned(), "first".to_owned()),
        ]),
        Row::from([
            (".id".to_owned(), "*2".to_owned()),
            ("name".to_owned(), "second".to_owned()),
            ("optional".to_owned(), "private-value".to_owned()),
        ]),
    ];
    let sample = PrintSample::from_rows(&rows);
    assert_eq!(
        sample.fields.get("name").and_then(|field| field.id.as_deref()),
        Some("*1")
    );
    assert_eq!(
        sample.fields.get("optional").and_then(|field| field.id.as_deref()),
        Some("*2")
    );
    assert_eq!(sample.row_id.as_deref(), Some("*1"));
    let mut entry = empty_coverage("/test/get".to_owned(), CommandOrigin::Discovered);
    entry.readable_properties = BTreeSet::from(["metadata-only".to_owned(), "name".to_owned()]);
    assert_eq!(
        sample.getter_properties(&entry),
        BTreeSet::from(["metadata-only".to_owned(), "name".to_owned(), "optional".to_owned()])
    );
    assert!(!serde_json::to_string(&entry).unwrap().contains("private-value"));
}

#[test]
fn only_explicitly_seeded_menus_use_audit_keys_as_row_ownership() {
    let static_row = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("interface".to_owned(), "audit-bridge".to_owned()),
    ]);
    let dynamic_row = Row::from([
        (".id".to_owned(), "*2".to_owned()),
        ("interface".to_owned(), "audit-bridge".to_owned()),
        ("dynamic".to_owned(), "true".to_owned()),
    ]);
    assert!(audit_owned_row("/ip/packing", &static_row));
    assert!(audit_owned_row("/tool/graphing/interface", &static_row));
    assert!(audit_owned_row("/ipv6/nd", &static_row));
    assert!(!audit_owned_row("/queue/interface", &static_row));
    assert!(!audit_owned_row("/ip/packing", &dynamic_row));
    let gmp = Row::from([
        (".id".to_owned(), "*3".to_owned()),
        ("groups".to_owned(), "229.1.1.1".to_owned()),
    ]);
    assert!(audit_owned_row("/routing/gmp", &gmp));
    assert!(!audit_owned_row("/routing/gmp", &static_row));
    let target = Row::from([
        (".id".to_owned(), "*4".to_owned()),
        ("dst-address".to_owned(), "192.0.2.2".to_owned()),
        ("port".to_owned(), "2055".to_owned()),
    ]);
    assert!(audit_owned_row("/ip/traffic-flow/target", &target));
    assert!(!audit_owned_row("/ip/traffic-flow/target", &gmp));
    let graphing_queue = Row::from([
        (".id".to_owned(), "*5".to_owned()),
        ("simple-queue".to_owned(), "audit-simple".to_owned()),
    ]);
    assert!(audit_owned_row("/tool/graphing/queue", &graphing_queue));
    assert!(!audit_owned_row("/tool/graphing/queue", &target));
    let graphing_resource = Row::from([
        (".id".to_owned(), "*6".to_owned()),
        ("allow-address".to_owned(), "192.0.2.0/24".to_owned()),
    ]);
    assert!(audit_owned_row("/tool/graphing/resource", &graphing_resource));
    let ntp_server = Row::from([
        (".id".to_owned(), "*7".to_owned()),
        ("address".to_owned(), "192.0.2.123".to_owned()),
    ]);
    assert!(audit_owned_row("/system/ntp/client/servers", &ntp_server));
    assert!(!audit_owned_row("/ip/traffic-flow/target", &ntp_server));
    let sample = PrintSample::from_menu_rows("/ip/packing", &[static_row, dynamic_row]);
    assert_eq!(sample.fixture_rows.len(), 1);
    assert_eq!(sample.fixture_rows[0].get(".id").map(String::as_str), Some("*1"));
}

#[test]
fn crl_ownership_requires_the_static_undownloaded_loopback_fixture() {
    let row = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("url".to_owned(), "http://127.0.0.1/audit.crl".to_owned()),
        ("dynamic".to_owned(), "false".to_owned()),
        ("invalid".to_owned(), "true".to_owned()),
        ("cert".to_owned(), "none".to_owned()),
    ]);
    assert!(audit_owned_row("/certificate/crl", &row));
    for (field, value) in [
        ("url", "https://production.example/crl"),
        ("dynamic", "true"),
        ("invalid", "false"),
        ("cert", "production-ca"),
    ] {
        let mut other = row.clone();
        other.insert(field.to_owned(), value.to_owned());
        assert!(!audit_owned_row("/certificate/crl", &other));
    }
    let mut missing_id = row;
    missing_id.remove(".id");
    assert!(!audit_owned_row("/certificate/crl", &missing_id));
}

#[test]
fn scep_request_ownership_requires_the_seeded_authority_and_subject() {
    let mut row = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("authority".to_owned(), "audit-ca-signed".to_owned()),
        ("common-name".to_owned(), "client.scep.audit.invalid".to_owned()),
    ]);
    assert!(audit_owned_row("/certificate/scep-server/requests", &row));
    row.insert("authority".to_owned(), "another-ca".to_owned());
    assert!(!audit_owned_row("/certificate/scep-server/requests", &row));
    row.insert("authority".to_owned(), "audit-ca-signed".to_owned());
    row.insert("common-name".to_owned(), "another-client".to_owned());
    assert!(!audit_owned_row("/certificate/scep-server/requests", &row));
    row.insert("common-name".to_owned(), "approved.scep.audit.invalid".to_owned());
    row.insert("dynamic".to_owned(), "true".to_owned());
    assert!(!audit_owned_row("/certificate/scep-server/requests", &row));
}

#[test]
fn scep_ownership_requires_the_disabled_seeded_path_and_signing_certificate() {
    let mut row = Row::from([
        (".id".to_owned(), "*1".to_owned()),
        ("path".to_owned(), "/scep/audit".to_owned()),
        ("ca-cert".to_owned(), "audit-ca-signed".to_owned()),
        ("disabled".to_owned(), "true".to_owned()),
    ]);
    assert!(audit_owned_row("/certificate/scep-server", &row));
    row.insert("ca-cert".to_owned(), "production-ca".to_owned());
    assert!(!audit_owned_row("/certificate/scep-server", &row));
    row.insert("ca-cert".to_owned(), "audit-ca-signed".to_owned());
    row.insert("disabled".to_owned(), "false".to_owned());
    assert!(!audit_owned_row("/certificate/scep-server", &row));
    row.insert("disabled".to_owned(), "true".to_owned());
    row.insert("dynamic".to_owned(), "true".to_owned());
    assert!(!audit_owned_row("/certificate/scep-server", &row));
}

#[test]
fn socks_ownership_requires_a_disabled_seeded_static_rule() {
    for address in ["198.18.0.0/24", "198.18.5.0/24"] {
        let mut row = Row::from([
            (".id".into(), "*1".into()),
            ("dst-address".into(), address.into()),
            ("disabled".into(), "true".into()),
        ]);
        assert!(audit_owned_row("/ip/socks/access", &row));
        assert!(!audit_owned_row("/ip/proxy/access", &row));
        row.insert("dynamic".into(), "true".into());
        assert!(!audit_owned_row("/ip/socks/access", &row));
        row.remove("dynamic");
        row.insert("disabled".into(), "false".into());
        assert!(!audit_owned_row("/ip/socks/access", &row));
        row.insert("disabled".into(), "true".into());
        row.insert("dst-address".into(), "198.18.6.0/24".into());
        assert!(!audit_owned_row("/ip/socks/access", &row));
    }
}

#[test]
fn singleton_getter_omits_an_advertised_but_unusable_number_argument() {
    let singleton = PrintSample::from_rows(&[Row::from([("enabled".to_owned(), "true".to_owned())])]);
    let mut entry = empty_coverage("/mpls/ldp/get".to_owned(), CommandOrigin::Candidate);
    entry.arguments.insert("number".to_owned());
    let field = singleton.fields.get("enabled");
    assert_eq!(getter_number(&entry, &singleton, field), Ok(None));

    let unidentified = PrintSample::from_rows(&[
        Row::from([("enabled".to_owned(), "true".to_owned())]),
        Row::from([("enabled".to_owned(), "false".to_owned())]),
    ]);
    assert_eq!(
        getter_number(&entry, &unidentified, unidentified.fields.get("enabled")),
        Err(CommandFailureKind::MissingScalar)
    );
}

#[tokio::test]
async fn incomplete_discovery_retains_sibling_commands_and_the_exact_bad_path() {
    let inspect = "/console/inspect";
    let router = Router::start(vec![
        Exchange::reply(
            inspect,
            &[
                &["!re", "=type=child", "=node-type=dir", "=name=ip"],
                &["!re", "=type=child", "=node-type=dir", "=name=ip"],
                &["!re", "=type=child", "=node-type=dir", "=name=.."],
                &["!re", "=type=child", "=node-type=dir", "=name=bad"],
            ],
        ),
        Exchange::reply(inspect, &[&["!re", "=type=child", "=name=missing-kind"]]),
        Exchange::reply(
            inspect,
            &[
                &["!re", "=type=child", "=node-type=cmd", "=name=print"],
                &["!re", "=type=child", "=node-type=cmd", "=name=get"],
            ],
        ),
        Exchange::reply(inspect, &[]),
        Exchange::reply(
            inspect,
            &[&["!re", "=type=child", "=node-type=arg", "=name=value-name"]],
        ),
        Exchange::reply(
            inspect,
            &[&["!re", "=type=syntax", "=symbol-type=explanation", "=symbol=address"]],
        ),
    ])
    .await;
    let mut probe = Probe::connect(&router.target).await.unwrap();
    let inventory = discovery::discover(&mut probe, &MikrotikDConfig::new("fixture")).await;
    assert_eq!(inventory.discovery, DiscoveryStatus::Incomplete);
    assert_eq!(inventory.discovery_failures.len(), 1);
    let error = &inventory.discovery_failures[0];
    assert_eq!(error.kind, CommandFailureKind::Decoding);
    assert_eq!(error.command, "/console/inspect request=child path=bad");
    assert_eq!(inventory.commands.len(), 2);
    assert_eq!(inventory.commands[0].command, "/ip/get");
    assert_eq!(inventory.commands[1].command, "/ip/print");
    for entry in inventory.commands {
        assert_eq!(entry.readable_properties, BTreeSet::from(["address".into()]));
    }
    assert_eq!(probe.inspections, 6);
    let requests = router.requests().await;
    assert!(requests[5].contains(&"=path=ip,get,value-name".into()));
}

#[tokio::test]
async fn only_an_unsupported_root_marks_discovery_unsupported() {
    for (message, status) in [
        ("no such command", DiscoveryStatus::Unsupported),
        ("invalid request", DiscoveryStatus::Incomplete),
    ] {
        let router = Router::start(vec![Exchange::reply(
            "/console/inspect",
            &[&["!trap", &format!("=message={message}")]],
        )])
        .await;
        let mut probe = Probe::connect(&router.target).await.unwrap();
        let result = discovery::discover(&mut probe, &MikrotikDConfig::new("fixture")).await;
        assert_eq!(result.discovery, status);
        assert!(result.commands.is_empty());
        assert_eq!(result.discovery_failures.len(), 1);
        assert_eq!(probe.inspections, 0);
        assert_eq!(router.requests().await.len(), 1);
    }
}
