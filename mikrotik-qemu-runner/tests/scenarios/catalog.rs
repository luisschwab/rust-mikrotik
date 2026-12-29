// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn bundled_scenarios_parse() {
    for file_name in SCENARIOS {
        let scenario_conf =
            ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios").join(file_name))
                .expect("scenario should parse");
        assert!(!scenario_conf.name.is_empty());
        assert!(!scenario_conf.devices.is_empty());
    }
}

#[test]
fn every_version_has_nontransmitting_nested_header_and_port_range_readbacks() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for guest in &scenario.devices {
        let nested = guest
            .bootstrap
            .iter()
            .find(|step| {
                step.command == "/tool/traffic-generator/packet-template/add"
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "name" && attribute.value.as_deref() == Some("audit-nested"))
            })
            .unwrap();
        assert!(
            nested
                .attributes
                .iter()
                .any(|attribute| attribute.key == "udp-src-port" && attribute.value.as_deref() == Some("5000-5003"))
        );
        assert!(
            guest
                .bootstrap
                .iter()
                .any(|step| step.command == "/tool/traffic-generator/packet-template/print"
                    && step.expectation.as_ref().is_some_and(|expect| expect
                        .values
                        .get("ip-src")
                        .is_some_and(|value| value == "192.0.2.1,198.51.100.1")))
        );
        assert!(!guest.bootstrap.iter().any(|step| {
            step.command == "/tool/traffic-generator/stream/add"
                && step.attributes.iter().any(|attribute| {
                    attribute.key == "tx-template" && attribute.value.as_deref() == Some("audit-nested")
                })
        }));
    }
}

#[test]
fn every_version_verifies_owned_execute_output_and_cleanup() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for guest in &scenario.devices {
        let execution = guest
            .bootstrap
            .iter()
            .filter(|step| step.command == "/execute")
            .collect::<Vec<_>>();
        assert_eq!(
            execution.len(),
            if guest.version.as_str().starts_with("7.") { 2 } else { 1 }
        );
        assert!(execution.iter().any(|step| {
            step.attributes
                .iter()
                .any(|attribute| attribute.key == "file" && attribute.value.as_deref() == Some("audit-root-execute"))
        }));
        assert!(
            guest
                .bootstrap
                .iter()
                .any(|step| step.expectation.as_ref().is_some_and(|expectation| expectation
                    .values
                    .get("contents")
                    .is_some_and(|value| value == "owned-execute-fixture\r\n")))
        );
        assert!(
            guest.bootstrap.iter().any(
                |step| step
                    .expectation
                    .as_ref()
                    .is_some_and(|expectation| expectation.count == 0
                        && expectation
                            .select
                            .get("name")
                            .is_some_and(|name| name == "audit-root-execute.txt"))
            )
        );
    }
}

#[test]
fn legacy_bfd_and_virtual_links_have_asserted_v6_stress_rows() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let is_v6 = device.version.as_str().starts_with("6.");
        for (menu, marker, required) in [
            (
                "/routing/bfd/interface",
                "audit-bfd-v6",
                &["interface", "interval", "min-rx", "multiplier", "disabled"][..],
            ),
            (
                "/routing/ospf/virtual-link",
                "audit-virtual-link-v6",
                &["neighbor-id", "transit-area", "authentication", "use-bfd", "disabled"][..],
            ),
        ] {
            let readbacks = device
                .bootstrap
                .iter()
                .filter(|step| step.command == format!("{menu}/print"))
                .filter_map(|step| step.expectation.as_ref())
                .filter(|expectation| expectation.select.get("comment").is_some_and(|value| value == marker))
                .collect::<Vec<_>>();
            assert_eq!(
                readbacks.len(),
                usize::from(is_v6),
                "{} {menu}",
                device.version.as_str()
            );
            for expectation in readbacks {
                assert_eq!(expectation.count, 1);
                for field in required {
                    assert!(
                        expectation.values.contains_key(*field),
                        "{} {menu} {field}",
                        device.version.as_str()
                    );
                }
            }
        }
    }
}

#[test]
fn every_version_checks_selected_kid_control_pause_and_resume() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        for operation in ["pause", "resume"] {
            assert!(device.bootstrap.iter().any(|step| {
                step.command == format!("/ip/kid-control/{operation}")
                    && step.target.as_ref().is_some_and(|target| {
                        target.command == "/ip/kid-control/print"
                            && target.select.get("name").is_some_and(|name| name == "audit-kid")
                    })
            }));
        }
        for (name, paused) in [
            ("audit-kid", "true"),
            ("audit-kid", "false"),
            ("audit-kid-pause-peer", "false"),
        ] {
            assert!(device.bootstrap.iter().any(|step| {
                step.command == "/ip/kid-control/print"
                    && step.expectation.as_ref().is_some_and(|expected| {
                        expected.count == 1
                            && expected.select.get("name").is_some_and(|value| value == name)
                            && expected.values.get("paused").is_some_and(|value| value == paused)
                            && expected.values.get("disabled").is_some_and(|value| value == "true")
                    })
            }));
        }
    }
}
