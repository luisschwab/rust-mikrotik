// SPDX-License-Identifier: MIT OR Apache-2.0

use core::num::NonZeroUsize;
use std::collections::BTreeSet;

use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::console::ConsoleSyntax;
use serde::Deserialize;

use super::super::SchemaAuditReport;
use super::super::SchemaTargetFailure;
use super::super::inventory::CommandExercise;
use super::super::inventory::CommandFailure;
use super::super::inventory::CommandFailureKind;
use super::super::inventory::CommandInventory;
use super::super::inventory::CommandOrigin;
use super::super::inventory::DiscoveryStatus;
use super::super::inventory::PropertyProbeFailure;
use super::super::inventory::empty_coverage;
use super::planning::validate;
use super::verification::retained_failures;
use super::verification::verified;
use super::workers::exhausted_connections;
use super::workers::plans;
use super::workers::unavailable_in_enabled_profile;
use super::*;

#[test]
fn resumed_v6_ipv6_rows_require_activation_after_captured_missing_parent() {
    let captures: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../mikrotik-types/tests/fixtures/chr-owned-control-row-families.json"
    ))
    .unwrap();
    let missing = captures
        .as_array()
        .unwrap()
        .iter()
        .find(|capture| capture["version"] == "6.49.22" && capture["command"] == "/ipv6/pool/add")
        .unwrap();
    let message = missing["traps"][0]["message"].as_str().unwrap();
    assert_eq!(message, "no such command prefix");
    let mut entry = empty_coverage("/ipv6/pool/reset".into(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::Unavailable(CommandFailure {
        command: entry.command.clone(),
        kind: CommandFailureKind::Unsupported,
        message: message.into(),
    });
    let prior = SchemaAuditReport {
        inventories: vec![CommandInventory {
            router: "owned".into(),
            router_os_version: "6.49.22".into(),
            discovery: DiscoveryStatus::Unsupported,
            discovery_failures: vec![],
            commands: vec![entry.clone()],
        }],
        ..SchemaAuditReport::default()
    };
    assert!(
        plans("6.49.22", Some(&prior), &BTreeSet::from([MenuFamily::Ipv6Pool]))[0]
            .1
            .contains("reset")
    );
    if let CommandExercise::Unavailable(failure) = &mut entry.exercise {
        failure.message = "no such command".into();
    }
    assert!(unavailable_in_enabled_profile("6.49.22", &entry));
    assert!(unavailable_in_enabled_profile(
        "7.24.5",
        &prior.inventories[0].commands[0]
    ));
}

#[test]
fn ppp_profile_unset_witness_is_advertised_by_captured_routeros_grammar() {
    assert_ppp_unset(
        MenuFamily::PppProfile,
        "ppp,profile,unset,value-name",
        include_str!("../../../tests/fixtures/chr-ppp-profile-unset-grammar.json"),
    );
}

#[test]
fn ppp_secret_unset_witness_is_advertised_by_captured_routeros_grammar() {
    assert_ppp_unset(
        MenuFamily::PppSecret,
        "ppp,secret,unset,value-name",
        include_str!("../../../tests/fixtures/chr-ppp-secret-unset-grammar.json"),
    );
}

fn assert_ppp_unset(family: MenuFamily, path: &str, json: &str) {
    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        command: String,
        path: String,
        rows: Vec<ConsoleSyntax>,
    }
    let capture: Capture = serde_json::from_str(json).unwrap();
    assert_eq!(capture.router_os_version, "7.24.5");
    assert_eq!(capture.command, "/console/inspect");
    assert_eq!(capture.path, path);
    let (field, _) = family.unset_value();
    assert!(capture.rows.iter().any(|entry| {
        entry.kind.as_deref() == Some("syntax")
            && entry.symbol_type.as_deref() == Some("explanation")
            && entry.nested == Some(2)
            && entry.symbol.as_deref() == Some(field)
    }));
}

#[test]
fn guest_reconnect_budget_requires_three_consecutive_connection_failures() {
    assert!(!exhausted_connections(0));
    assert!(!exhausted_connections(1));
    assert!(!exhausted_connections(2));
    assert!(exhausted_connections(3));
    assert!(exhausted_connections(4));
}

#[test]
fn checked_no_op_requires_assertions_and_cannot_be_reported_as_a_mutation() {
    let mut entry = empty_coverage("/system/script/environment/comment".into(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::CheckedNoOp { assertions: 0 };
    assert!(!verified(&entry));
    entry.exercise = CommandExercise::CheckedNoOp { assertions: 5 };
    assert!(verified(&entry));
    let serialized = serde_json::to_value(&entry.exercise).unwrap();
    assert!(serialized.get("CheckedNoOp").is_some());
    assert!(serialized.get("ProbedMutation").is_none());
    assert!(serialized.get("CheckedRejection").is_none());
}

#[test]
fn checked_rejections_need_state_assertions_and_are_distinct_from_failures() {
    let mut entry = empty_coverage("/interface/pppoe-client/unset".into(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::CheckedRejection { assertions: 0 };
    assert!(!verified(&entry));
    entry.exercise = CommandExercise::CheckedRejection { assertions: 4 };
    assert!(verified(&entry));
    let serialized = serde_json::to_value(&entry.exercise).unwrap();
    assert!(serialized.get("CheckedRejection").is_some());
    assert!(serialized.get("ProbedMutation").is_none());
    assert!(serialized.get("Unavailable").is_none());
}

#[test]
fn resume_is_version_local_and_zero_assertion_calls_do_not_close_work() {
    let mut entry = empty_coverage("/ip/pool/set".into(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::ProbedMutation { assertions: 0 };
    let mut prior = SchemaAuditReport::default();
    prior.inventories.push(CommandInventory {
        router: "owned".into(),
        router_os_version: "7.24.5".into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: vec![entry],
    });
    let families = BTreeSet::from([MenuFamily::IpPool]);
    assert!(plans("7.24.5", Some(&prior), &families)[0].1.contains("set"));
    prior.inventories[0].commands[0].exercise = CommandExercise::ProbedMutation { assertions: 1 };
    assert!(!plans("7.24.5", Some(&prior), &families)[0].1.contains("set"));
    assert!(plans("6.49.22", Some(&prior), &families)[0].1.contains("set"));
}

#[test]
fn root_variable_work_is_distinct_from_the_environment_setter() {
    let family = MenuFamily::ScriptEnvironment;
    assert_eq!(family.operation_path("set"), "/system/script/environment/set");
    assert_eq!(family.operation_path("/set"), "/set");
    let mut entry = empty_coverage(family.operation_path("set"), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::ProbedMutation { assertions: 2 };
    let mut prior = SchemaAuditReport::default();
    prior.inventories.push(CommandInventory {
        router: "owned".into(),
        router_os_version: "7.24.5".into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: vec![entry],
    });
    let families = BTreeSet::from([family]);
    let pending = &plans("7.24.5", Some(&prior), &families)[0].1;
    assert!(!pending.contains("set"));
    assert!(pending.contains("/set"));
    let mut root = empty_coverage("/set".into(), CommandOrigin::Fixture);
    root.exercise = CommandExercise::CheckedNoOp { assertions: 6 };
    prior.inventories[0].commands.push(root);
    assert!(!plans("7.24.5", Some(&prior), &families)[0].1.contains("/set"));
    assert!(plans("6.49.22", Some(&prior), &families)[0].1.contains("/set"));
}

#[test]
fn independent_contracts_use_distinct_menus_and_private_markers() {
    let menus: BTreeSet<_> = MenuFamily::ALL.into_iter().map(MenuFamily::menu).collect();
    assert_eq!(menus.len(), MenuFamily::ALL.len());
    for family in MenuFamily::ALL {
        if family.settings_values().is_some() {
            assert!(!family.operations().contains(&"add"));
            assert!(!family.operations().contains(&"remove"));
            continue;
        }
        for index in 0..2 {
            let attributes = family.attributes(index);
            assert!(attributes.iter().any(|(key, value)| *key == family.selector()
                && (value.starts_with("audit-batch-")
                    || matches!(
                        family,
                        MenuFamily::GraphingResource
                            | MenuFamily::SocksAccess
                            | MenuFamily::NtpClientServer
                            | MenuFamily::RipStaticNeighbor
                            | MenuFamily::PimBsrCandidate
                            | MenuFamily::PimRpCandidate
                            | MenuFamily::PimStaticRp
                            | MenuFamily::OspfRange
                            | MenuFamily::OspfStaticNeighbor
                            | MenuFamily::LegacyOspfNbmaNeighbor
                            | MenuFamily::LegacyOspfNetwork
                            | MenuFamily::LegacyRipNetwork
                            | MenuFamily::LegacyOspfVirtualLink
                    ) && (value.starts_with("192.0.2.") || value == "198.51.100.0/24")
                    || matches!(
                        family,
                        MenuFamily::GraphingInterface
                            | MenuFamily::Gmp
                            | MenuFamily::LegacyBfdInterface
                            | MenuFamily::UpnpInterfaceClearing
                            | MenuFamily::LegacyRouteVrfClearing
                    ) && value == &format!("ether{}", 2 + index)
                    || matches!(family, MenuFamily::WirelessAccessList | MenuFamily::WirelessConnectList)
                        && value == &format!("02:54:00:00:01:{:02x}", index + 1)
                    || family == MenuFamily::BridgeHostClearing
                        && value == &format!("02:54:00:00:91:{:02x}", index + 1)
                    || family == MenuFamily::NtpKey && value == &(4300 + index).to_string()
                    || family == MenuFamily::ScriptEnvironment && value.starts_with("auditBatchEnvironment")
                    || family == MenuFamily::LoggingAction
                        && value == &format!("auditbatchsystemloggingaction{index}")
                    || matches!(
                        family,
                        MenuFamily::Ethernet
                            | MenuFamily::Ipv6Nd
                            | MenuFamily::Dot1xServer
                            | MenuFamily::SerialRemoteAccess
                            | MenuFamily::MplsTeInterface
                            | MenuFamily::MplsInterface
                            | MenuFamily::MplsLdpInterface
                            | MenuFamily::RomonPort
                    ) && matches!(value.as_str(), "ether1" | "ether2")
                    || family == MenuFamily::NdPrefix && value.starts_with("2001:db8:54:")
                    || family == MenuFamily::SerialRemoteAccess && matches!(value.as_str(), "35000" | "35001"))));
        }
    }
    assert!(!MenuFamily::IpPool.operations().contains(&"disable"));
}
#[tokio::test]
async fn fully_resolved_resume_does_not_boot_a_guest() {
    let config = ScenarioConfig::parse("name = 'no-boot'\n[[routers]]\nname = 'owned'\nversion = '7.24.5'\n").unwrap();
    let commands = MenuFamily::IpPool
        .operations()
        .into_iter()
        .map(|operation| {
            let mut entry = empty_coverage(format!("/ip/pool/{operation}"), CommandOrigin::Fixture);
            entry.exercise = CommandExercise::ProbedMutation { assertions: 1 };
            entry
        })
        .collect();
    let mut prior = SchemaAuditReport::default();
    prior.inventories.push(CommandInventory {
        router: "owned".into(),
        router_os_version: "7.24.5".into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands,
    });
    let options = MenuBatchOptions::new(NonZeroUsize::new(2).unwrap()).with_families([MenuFamily::IpPool]);
    let result = audit_menu_batch_schema(&config, Some(&prior), &options).await.unwrap();
    assert_eq!(result.statistics.boot_ms, 0.0);
    assert!(result.statistics.families.is_empty());
    assert!(result.report.inventories.is_empty());
}

#[tokio::test]
async fn singleton_contracts_reject_preconfigured_guests_before_boot() {
    let config = ScenarioConfig::parse(
        "name = 'reject-bootstrap'\n[[routers]]\nname = 'owned'\nversion = '7.24.5'\nbootstrap = ['/system/identity/set name=preconfigured']\n",
    ).unwrap();
    let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([MenuFamily::DnsSettings]);
    let error = audit_menu_batch_schema(&config, None, &options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("singleton contracts and built-in resources require no bootstrap")
    );
}

#[test]
fn existing_read_and_bootstrap_evidence_is_not_reported_as_a_new_command() {
    let mut entry = empty_coverage("/ip/pool/add".into(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::Bootstrap { calls: 1 };
    let mut read = empty_coverage("/ip/pool/print".into(), CommandOrigin::Fixture);
    read.exercise = CommandExercise::Read { rows: 0 };
    let mut prior = SchemaAuditReport::default();
    prior.inventories.push(CommandInventory {
        router: "owned".into(),
        router_os_version: "7.24.5".into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: vec![entry, read],
    });
    let pending = plans("7.24.5", Some(&prior), &BTreeSet::from([MenuFamily::IpPool]));
    assert!(!pending[0].1.contains("add"));
    assert!(!pending[0].1.contains("print"));
    assert!(pending[0].1.contains("get"));
}
#[test]
fn resource_contracts_require_an_isolated_port_before_boot() {
    let mut config = ScenarioConfig::parse("name='geometry'\n[[routers]]\nname='owned'\nversion='7.24.5'\n").unwrap();
    for family in [
        MenuFamily::Ethernet,
        MenuFamily::NdPrefix,
        MenuFamily::Dot1xServer,
        MenuFamily::MplsTeInterface,
        MenuFamily::MplsInterface,
        MenuFamily::MplsLdpInterface,
        MenuFamily::RomonPort,
    ] {
        let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([family]);
        assert!(validate(&config, &options).is_err());
        config.devices[0] = config.devices[0].clone().with_isolated_ethernet_ports(1);
        assert!(validate(&config, &options).is_ok());
        config.devices[0] = config.devices[0].clone().with_isolated_ethernet_ports(0);
    }
}
#[test]
fn infrastructure_rows_require_two_isolated_ports_before_boot() {
    let mut config = ScenarioConfig::parse("name='geometry'\n[[routers]]\nname='owned'\nversion='7.24.5'\n").unwrap();
    for family in [
        MenuFamily::UpnpInterfaceClearing,
        MenuFamily::TrafficRawPacketTemplate,
        MenuFamily::Ipv6DhcpClientClearing,
        MenuFamily::Bonding,
        MenuFamily::BridgePort,
        MenuFamily::Dot1xClient,
        MenuFamily::Macsec,
        MenuFamily::GraphingInterface,
        MenuFamily::TrafficGeneratorPort,
        MenuFamily::TrafficPacketTemplate,
        MenuFamily::TrafficGeneratorStream,
        MenuFamily::BridgeMstOverride,
        MenuFamily::Gmp,
        MenuFamily::IsisInterfaceTemplate,
    ] {
        let options = MenuBatchOptions::new(NonZeroUsize::new(1).unwrap()).with_families([family]);
        for ports in [0, 1] {
            config.devices[0] = config.devices[0].clone().with_isolated_ethernet_ports(ports);
            assert!(validate(&config, &options).is_err());
        }
        config.devices[0] = config.devices[0].clone().with_isolated_ethernet_ports(2);
        assert!(validate(&config, &options).is_ok());
    }
}
#[test]
fn successful_getters_do_not_hide_another_failed_property_on_the_same_command() {
    let mut entry = empty_coverage("/routing/bgp/vpls/get".into(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::Read { rows: 4 };
    entry.assertions = 3;
    entry.property_failures.push(PropertyProbeFailure {
        property: "rd".into(),
        kind: CommandFailureKind::ValueMismatch,
    });
    let mut prior = SchemaAuditReport::default();
    prior.inventories.push(CommandInventory {
        router: "owned".into(),
        router_os_version: "7.24.5".into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: vec![entry],
    });
    let families = BTreeSet::from([MenuFamily::BgpVpls]);
    assert!(plans("7.24.5", Some(&prior), &families)[0].1.contains("get"));
    assert!(retained_failures("6.49.22", Some(&prior)).is_empty());
    prior.inventories[0].commands[0].property_failures.clear();
    assert!(!plans("7.24.5", Some(&prior), &families)[0].1.contains("get"));
}

#[test]
fn later_supporting_set_success_does_not_hide_a_retained_failure() {
    let mut entry = empty_coverage("/ip/pool/set".into(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::ProbedMutation { assertions: 1 };
    let mut prior = SchemaAuditReport::default();
    prior.inventories.push(CommandInventory {
        router: "owned".into(),
        router_os_version: "7.24.5".into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: vec![entry],
    });
    prior.target_failures.push(SchemaTargetFailure {
        router_os_version: "7.24.5".into(),
        router: "/ip/pool".into(),
        message: "/ip/pool/set: a different setter argument timed out".into(),
    });
    let families = BTreeSet::from([MenuFamily::IpPool]);
    assert!(plans("7.24.5", Some(&prior), &families)[0].1.contains("set"));
    assert!(retained_failures("6.49.22", Some(&prior)).is_empty());
    prior.target_failures.clear();
    assert!(!plans("7.24.5", Some(&prior), &families)[0].1.contains("set"));
}

#[test]
fn row_updates_have_unique_arguments_and_leave_selection_to_the_engine() {
    for family in MenuFamily::ALL {
        if family.settings_values().is_some() || !family.operations().contains(&"set") {
            continue;
        }
        let changes = family.changes();
        assert!(!changes.is_empty(), "{family:?}");
        let mut keys = BTreeSet::new();
        for (key, _) in changes {
            assert!(!matches!(key, "" | ".id" | "numbers"), "{family:?}: {key}");
            assert!(keys.insert(key), "{family:?}: duplicate {key}");
        }
    }
}
