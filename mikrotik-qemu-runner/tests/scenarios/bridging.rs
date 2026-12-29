// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn every_catalog_guest_checks_nondefault_bridge_port_priority() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        assert!(
            device.bootstrap.iter().any(|step| {
                step.command == "/interface/bridge/port/print"
                    && step.expectation.as_ref().is_some_and(|expected| {
                        expected.count == 1
                            && expected
                                .select
                                .get("comment")
                                .is_some_and(|value| value == "audit-access")
                            && expected.values.get("priority").is_some_and(|value| value == "0x40")
                            && expected.values.get("pvid").is_some_and(|value| value == "4090")
                    })
            }),
            "{} priority readback",
            device.version.as_str()
        );
    }
}

#[test]
fn certificate_roundtrips_resolve_the_owned_public_file_id() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let imports = device
            .bootstrap
            .iter()
            .filter(|step| step.command == "/certificate/import")
            .collect::<Vec<_>>();
        assert!(!imports.is_empty(), "{} import fixture", device.version.as_str());
        for (export_index, _) in device
            .bootstrap
            .iter()
            .enumerate()
            .filter(|(_, step)| step.command == "/certificate/export-certificate")
        {
            let import_index = device
                .bootstrap
                .iter()
                .enumerate()
                .skip(export_index + 1)
                .find(|(_, step)| step.command == "/certificate/import")
                .unwrap()
                .0;
            assert!(
                device.bootstrap[export_index + 1..import_index].iter().any(|step| {
                    step.command == "/ping"
                        && step.attributes.iter().any(|attribute| {
                            attribute.key == "address" && attribute.value.as_deref() == Some("127.0.0.1")
                        })
                        && step.expectation.as_ref().is_some_and(|expect| {
                            expect.values.get("received").is_some_and(|value| value == "6")
                                && expect.values.get("packet-loss").is_some_and(|value| value == "0")
                        })
                }),
                "{} export settling read at {export_index}",
                device.version.as_str()
            );
        }
        for step in imports {
            assert!(!step.attributes.iter().any(|attribute| attribute.key == "file-name"));
            assert!(step.attribute_sources.iter().any(|source| {
                source.argument == "file-name"
                    && source.command == "/file/print"
                    && source.field == ".id"
                    && source
                        .select
                        .get("name")
                        .is_some_and(|value| value == "audit-public-roundtrip.crt")
            }));
        }
    }
}

#[test]
fn scoped_ipv6_echoes_require_all_replies_after_a_bounded_loopback_read() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario
        .devices
        .into_iter()
        .filter(|device| device.version.as_str().starts_with("7."))
    {
        let index = device
            .bootstrap
            .iter()
            .position(|step| {
                step.command == "/ping"
                    && step.attributes.iter().any(|attribute| {
                        attribute.key == "address" && attribute.value.as_deref() == Some("fe80::91%audit-diagnostics")
                    })
            })
            .unwrap();
        let previous = &device.bootstrap[index - 1];
        assert_eq!(previous.command, "/ping");
        assert!(
            previous
                .attributes
                .iter()
                .any(|attribute| attribute.key == "address" && attribute.value.as_deref() == Some("::1"))
        );
        assert!(
            previous
                .attributes
                .iter()
                .any(|attribute| attribute.key == "count" && attribute.value.as_deref() == Some("5"))
        );
        let expectation = device.bootstrap[index].expectation.as_ref().unwrap();
        assert_eq!(expectation.select.get("sent").map(String::as_str), Some("4"));
        assert_eq!(expectation.values.get("received").map(String::as_str), Some("4"));
        assert_eq!(expectation.values.get("packet-loss").map(String::as_str), Some("0"));
    }
}

#[test]
fn macsec_and_gmp_fixtures_follow_the_release_cipher_schema() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let is_v7 = device.version.as_str().starts_with("7.");
        for menu in ["/interface/macsec/profile", "/interface/macsec", "/routing/gmp"] {
            let adds = device
                .bootstrap
                .iter()
                .filter(|step| step.command == format!("{menu}/add"))
                .count();
            let readbacks = device
                .bootstrap
                .iter()
                .filter(|step| step.command == format!("{menu}/print") && step.expectation.is_some())
                .count();
            assert_eq!(adds, usize::from(is_v7), "{} {menu} add", device.version.as_str());
            assert_eq!(readbacks, adds, "{} {menu} readback", device.version.as_str());
        }
        if is_v7 {
            let profile = device
                .bootstrap
                .iter()
                .find(|step| step.command == "/interface/macsec/profile/add")
                .unwrap();
            let has_ciphers = profile.attributes.iter().any(|attribute| attribute.key == "ciphers");
            let minor = device
                .version
                .as_str()
                .split('.')
                .nth(1)
                .unwrap()
                .parse::<u32>()
                .unwrap();
            assert_eq!(
                has_ciphers,
                minor >= 23,
                "{} MACsec cipher argument",
                device.version.as_str()
            );
        }
    }
}

#[test]
fn v7_dot1x_ntp_and_ospf_templates_have_configured_readbacks() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let is_v7 = device.version.as_str().starts_with("7.");
        for menu in [
            "/interface/dot1x/client",
            "/system/ntp/key",
            "/routing/ospf/interface-template",
        ] {
            let added = device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{menu}/add"));
            let asserted = device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{menu}/print") && step.expectation.is_some());
            assert_eq!(added, is_v7, "{} {menu} add", device.version.as_str());
            assert_eq!(asserted, is_v7, "{} {menu} readback", device.version.as_str());
        }
    }
}

#[test]
fn all_versions_configure_a_mesh_port_and_read_it_back() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let added = device
            .bootstrap
            .iter()
            .any(|step| step.command == "/interface/mesh/port/add");
        let asserted = device
            .bootstrap
            .iter()
            .any(|step| step.command == "/interface/mesh/port/print" && step.expectation.is_some());
        assert!(added, "{} mesh port add", device.version.as_str());
        assert!(asserted, "{} mesh port readback", device.version.as_str());
    }
}

#[test]
fn all_versions_configure_bridge_and_firewall_calea_rules() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        for menu in ["/interface/bridge/calea", "/ip/firewall/calea"] {
            assert_eq!(
                device
                    .bootstrap
                    .iter()
                    .filter(|step| step.command == format!("{menu}/add"))
                    .count(),
                2,
                "{} {menu} add",
                device.version.as_str()
            );
            assert!(
                device
                    .bootstrap
                    .iter()
                    .filter(|step| step.command == format!("{menu}/add"))
                    .all(|step| step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "sniff-target-port")),
                "{} {menu} enabled rule requires a mirror port",
                device.version.as_str()
            );
            assert_eq!(
                device
                    .bootstrap
                    .iter()
                    .filter(|step| step.command == format!("{menu}/print") && step.expectation.is_some())
                    .count(),
                2,
                "{} {menu} readback",
                device.version.as_str()
            );
        }
    }
    assert_eq!(
        PrintCommand::Interface(Interface::BridgeCaleaRule).as_path(),
        "/interface/bridge/calea/print"
    );
    assert_eq!(
        PrintCommand::Ip(Ip::FirewallCaleaRule).as_path(),
        "/ip/firewall/calea/print"
    );
}

#[test]
fn v7_isis_move_has_two_templates_in_one_instance() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let count = device
            .bootstrap
            .iter()
            .filter(|step| {
                step.command == "/routing/isis/interface-template/add"
                    && step.attributes.iter().any(|attribute| {
                        attribute.key == "instance" && attribute.value.as_deref() == Some("audit-isis")
                    })
            })
            .count();
        assert_eq!(
            count,
            if device.version.as_str().starts_with("7.") {
                2
            } else {
                0
            }
        );
        let moves = device
            .bootstrap
            .iter()
            .filter(|step| step.command == "/routing/isis/interface-template/move")
            .collect::<Vec<_>>();
        if device.version.as_str().starts_with("7.") {
            assert_eq!(moves.len(), 2);
            assert_eq!(moves[0].attribute_sources.len(), 1);
            assert_eq!(moves[0].attribute_sources[0].argument, "destination");
            assert_eq!(moves[0].attribute_sources[0].field, ".id");
            assert!(moves[1].attribute_sources.is_empty());
        } else {
            assert!(moves.is_empty());
        }
    }
}

#[test]
fn all_versions_configure_mst_instances_and_port_overrides() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        assert!(
            device.bootstrap.iter().any(|step| {
                step.command == "/interface/eoip/add"
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "name" && attribute.value.as_deref() == Some("audit-mst-if"))
            }),
            "{} isolated MST port",
            device.version.as_str()
        );
        assert!(
            device.bootstrap.iter().any(|step| {
                step.command == "/interface/bridge/port/add"
                    && step.attributes.iter().any(|attribute| {
                        attribute.key == "interface" && attribute.value.as_deref() == Some("audit-mst-if")
                    })
            }),
            "{} MST bridge uses virtual port",
            device.version.as_str()
        );
        for menu in ["/interface/bridge/msti", "/interface/bridge/port/mst-override"] {
            assert!(
                device
                    .bootstrap
                    .iter()
                    .any(|step| step.command == format!("{menu}/add")),
                "{} {menu} add",
                device.version.as_str()
            );
            assert!(
                device
                    .bootstrap
                    .iter()
                    .any(|step| step.command == format!("{menu}/print") && step.expectation.is_some()),
                "{} {menu} readback",
                device.version.as_str()
            );
        }
    }
}

#[test]
fn v7_local_ospf_and_rip_fixtures_read_operational_rows() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let is_v7 = device.version.as_str().starts_with("7.");
        for path in [
            "/routing/ospf/interface/print",
            "/routing/ospf/lsa/print",
            "/routing/rip/interface/print",
        ] {
            let (selector, value) = match path {
                "/routing/ospf/interface/print" => ("area", "audit-ospf-live-area"),
                "/routing/ospf/lsa/print" => ("instance", "audit-ospf-live"),
                _ => ("instance", "audit-rip-live"),
            };
            let asserted = device.bootstrap.iter().any(|step| {
                step.command == path
                    && step
                        .expectation
                        .as_ref()
                        .is_some_and(|expectation| expectation.select.get(selector).is_some_and(|v| v == value))
            });
            assert_eq!(asserted, is_v7, "{} {path}", device.version.as_str());
        }
    }
}
