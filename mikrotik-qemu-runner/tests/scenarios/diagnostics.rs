// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn every_version_checks_loopback_diagnostics_and_preserves_management_configuration() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        assert_eq!(
            device.traffic_generation == TrafficGenerationActivation::Enable,
            device.version.as_str().starts_with("7.")
        );
        let address_field = if ["7.24", "7.25"]
            .iter()
            .any(|release| device.version.as_str().starts_with(release))
        {
            "available-from"
        } else {
            "address"
        };
        for service in ["www", "ftp"] {
            assert!(
                device.bootstrap.iter().any(|step| step.command == "/ip/service/print"
                    && step.expectation.as_ref().is_some_and(|expectation| expectation
                        .select
                        .get("name")
                        .is_some_and(|name| name == service)
                        && expectation
                            .values
                            .get(address_field)
                            .is_some_and(|value| value == "192.0.2.0/24"))),
                "{} lost {service} {address_field}",
                device.version.as_str()
            );
        }
        for (command, field, value) in [
            ("/ping", "packet-loss", "100"),
            ("/ping", "received", "3"),
            ("/tool/traceroute", "loss", "100"),
            ("/tool/traceroute", "sent", "1"),
            ("/ip/service/print", "disabled", "true"),
        ] {
            assert!(
                device.bootstrap.iter().any(|step| step.command == command
                    && step.expectation.as_ref().is_some_and(|expectation| expectation
                        .values
                        .get(field)
                        .is_some_and(|actual| actual == value))),
                "{} lost {command} {field}",
                device.version.as_str()
            );
        }
        assert!(device.bootstrap.iter().any(|step| step.command == "/tool/fetch"
            && step.expectation.as_ref().is_some_and(|expectation| {
                expectation
                    .select
                    .get("status")
                    .is_some_and(|actual| actual == "finished")
            })));
        for (mode, field, required) in [
            ("user", "data", true),
            (
                "user-with-headers",
                "http-headers",
                device.version.as_str().starts_with("7."),
            ),
        ] {
            assert_eq!(
                device.bootstrap.iter().any(|step| {
                    step.command == "/tool/fetch"
                        && step
                            .attributes
                            .iter()
                            .any(|attribute| attribute.key == "output" && attribute.value.as_deref() == Some(mode))
                        && step
                            .expectation
                            .as_ref()
                            .is_some_and(|expectation| expectation.fields.iter().any(|actual| actual == field))
                }),
                required,
                "{} lost fetch {mode}",
                device.version.as_str()
            );
        }
        assert_eq!(
            device.bootstrap.iter().any(|step| step.command == "/tool/ping"),
            device.version.as_str().starts_with("7.")
        );
    }
}

#[test]
fn every_version_has_bounded_authenticated_bandwidth_variants_and_cleanup() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let tests = device
            .bootstrap
            .iter()
            .filter(|step| step.command == "/tool/bandwidth-test")
            .collect::<Vec<_>>();
        assert_eq!(tests.len(), 6);
        for protocol in ["tcp", "udp"] {
            for direction in ["receive", "transmit", "both"] {
                let step = tests
                    .iter()
                    .find(|step| {
                        step.attributes.iter().any(|attribute| {
                            attribute.key == "protocol" && attribute.value.as_deref() == Some(protocol)
                        }) && step.attributes.iter().any(|attribute| {
                            attribute.key == "direction" && attribute.value.as_deref() == Some(direction)
                        })
                    })
                    .unwrap();
                for (field, value) in [
                    ("address", "127.0.0.1"),
                    ("duration", "2s"),
                    ("local-tx-speed", "100000"),
                    ("remote-tx-speed", "100000"),
                ] {
                    assert!(
                        step.attributes
                            .iter()
                            .any(|attribute| attribute.key == field && attribute.value.as_deref() == Some(value))
                    );
                }
                assert_eq!(step.expectation.as_ref().unwrap().select["status"], "done testing");
            }
        }
        assert!(device.bootstrap.iter().any(|step| step.command == "/user/print"
            && step.expectation.as_ref().is_some_and(|expectation| {
                expectation.count == 0
                    && expectation
                        .select
                        .get("name")
                        .is_some_and(|name| name == "audit-bandwidth")
            })));
        assert!(
            device
                .bootstrap
                .iter()
                .any(|step| step.command == "/tool/bandwidth-server/print"
                    && step.expectation.as_ref().is_some_and(|expectation| expectation
                        .values
                        .get("max-sessions")
                        .is_some_and(|value| value == "100")))
        );
    }
}

#[test]
fn v7_interface_resets_preserve_required_fields_without_reapplying_names() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        for family in ["ovpn-client", "pppoe-client", "vpls"] {
            let reset = format!("/interface/{family}/reset");
            let step = device.bootstrap.iter().find(|step| step.command == reset);
            assert_eq!(step.is_some(), device.version.as_str().starts_with("7."));
            if let Some(step) = step {
                assert!(step.target.is_some());
                assert!(!step.attributes.iter().any(|attribute| attribute.key == "name"));
                let marker = format!("audit-reset-{family}-changed");
                assert!(device.bootstrap.iter().any(|print| {
                    print.command == format!("/interface/{family}/print")
                        && print
                            .expectation
                            .as_ref()
                            .is_some_and(|expectation| expectation.values.get("comment") == Some(&marker))
                }));
                assert!(device.bootstrap.iter().any(|print| {
                    print.command == format!("/interface/{family}/print")
                        && print.expectation.as_ref().is_some_and(|expectation| {
                            expectation.count == 0
                                && expectation.select.get("name") == Some(&format!("audit-reset-{family}"))
                        })
                }));
            }
        }
    }
}

#[test]
fn address_family_diagnostics_keep_mac_and_ipv6_response_shapes() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let mac = device
            .bootstrap
            .iter()
            .find(|step| {
                step.command == "/ping"
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.value.as_deref() == Some("02:00:00:00:00:92"))
            })
            .unwrap();
        let expectation = mac.expectation.as_ref().unwrap();
        assert!(expectation.absent_fields.iter().any(|field| field == "host"));
        assert_eq!(expectation.values["status"], "timeout");
        for address in ["::1", "fe80::91%audit-diagnostics", "2001:db8:ffff:91::2"] {
            let ping = device.bootstrap.iter().find(|step| {
                step.command == "/ping"
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "address" && attribute.value.as_deref() == Some(address))
            });
            assert_eq!(ping.is_some(), device.version.as_str().starts_with("7."));
            if let Some(ping) = ping {
                let expectation = ping.expectation.as_ref().unwrap();
                assert!(expectation.values.contains_key("host"));
            }
        }
    }
}

#[test]
fn supported_singleton_resets_verify_defaults_and_restore_shared_configuration() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let v7 = device.version.as_str().starts_with("7.") && !device.version.as_str().starts_with("7.20.");
        for menu in ["/system/identity", "/system/note", "/ip/dns", "/ip/proxy"] {
            assert_eq!(
                device
                    .bootstrap
                    .iter()
                    .any(|step| step.command == format!("{menu}/reset")),
                v7
            );
        }
        if v7 {
            assert!(
                device
                    .bootstrap
                    .iter()
                    .any(|step| step.command == "/system/identity/print"
                        && step.expectation.as_ref().is_some_and(|expectation| expectation
                            .different_values
                            .get("name")
                            .is_some_and(|value| value == "audit-reset-identity")))
            );
            for (command, field, expected) in [
                ("/system/note/print", "note", "version-schema-audit"),
                ("/ip/dns/print", "max-concurrent-queries", "123"),
                ("/ip/dns/print", "cache-max-ttl", "1w"),
                ("/ip/dns/print", "servers", "192.0.2.53,192.0.2.54"),
                ("/ip/proxy/print", "max-client-connections", "17"),
                ("/ip/proxy/print", "max-client-connections", "600"),
                ("/ip/proxy/print", "cache-administrator", "audit@example.invalid"),
            ] {
                assert!(device.bootstrap.iter().any(|step| step.command == command
                    && step.expectation.as_ref().is_some_and(|expectation| {
                        expectation.values.get(field).is_some_and(|value| value == expected)
                    })));
            }
            assert!(device.bootstrap.iter().any(|step| {
                step.command == "/system/note/get"
                    && step
                        .expectation
                        .as_ref()
                        .is_some_and(|expectation| expectation.values.get("ret").is_some_and(String::is_empty))
            }));
        }
    }
}

#[test]
fn every_version_checks_uploads_and_removes_temporary_files_and_accounts() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        assert!(device.bootstrap.iter().any(|step| {
            step.command == "/tool/fetch"
                && step
                    .attributes
                    .iter()
                    .any(|attribute| attribute.key == "upload" && attribute.value.as_deref() == Some("yes"))
                && step
                    .expectation
                    .as_ref()
                    .is_some_and(|expectation| expectation.fields.iter().any(|field| field == "uploaded"))
        }));
        for (command, field, name) in [
            ("/file/print", "name", "audit-fetch-source.rsc"),
            ("/file/print", "name", "audit-fetch-uploaded.rsc"),
            ("/user/print", "name", "audit-fetch-upload"),
        ] {
            assert!(device.bootstrap.iter().any(|step| {
                step.command == command
                    && step.expectation.as_ref().is_some_and(|expectation| {
                        expectation.count == 0 && expectation.select.get(field).is_some_and(|value| value == name)
                    })
            }));
        }
        assert!(device.bootstrap.iter().any(|step| step.command == "/tool/flood-ping"));
        assert!(device.bootstrap.iter().any(|step| step.command == "/ip/service/print"
            && step.expectation.as_ref().is_some_and(|expectation| {
                expectation.select.get("name").is_some_and(|name| name == "ftp")
                    && expectation.values.get("disabled").is_some_and(|value| value == "true")
                    && expectation.values.get("port").is_some_and(|value| value == "2121")
            })));
    }
}

#[test]
fn every_version_enables_loopback_http_before_enrollment_and_restores_management() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let server = device
            .bootstrap
            .iter()
            .position(|step| step.command == "/certificate/scep-server/add")
            .unwrap();
        let enabled = device
            .bootstrap
            .iter()
            .position(|step| {
                step.command == "/ip/service/set"
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "port" && attribute.value.as_deref() == Some("80"))
                    && step.attributes.iter().any(|attribute| {
                        attribute.key == "address" && attribute.value.as_deref() == Some("127.0.0.1/32")
                    })
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "disabled" && attribute.value.as_deref() == Some("no"))
            })
            .unwrap();
        assert!(
            enabled < server,
            "{} attempts enrollment before enabling loopback HTTP",
            device.version.as_str()
        );
        let last_agent = device
            .bootstrap
            .iter()
            .rposition(|step| step.command == "/certificate/scep-server/ra/remove")
            .unwrap();
        let restored = device
            .bootstrap
            .iter()
            .enumerate()
            .skip(server)
            .find(|(_, step)| {
                step.command == "/ip/service/set"
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "disabled" && attribute.value.as_deref() == Some("yes"))
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "port" && attribute.value.as_deref() == Some("8081"))
                    && step.attributes.iter().any(|attribute| {
                        attribute.key == "address" && attribute.value.as_deref() == Some("192.0.2.0/24")
                    })
            })
            .unwrap()
            .0;
        assert!(
            restored > last_agent,
            "{} restores HTTP before finishing agent transitions",
            device.version.as_str()
        );
    }
}
