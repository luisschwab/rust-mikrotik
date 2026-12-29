// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn v6_initialization_and_certificate_work_precede_dependent_network_fixtures() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario
        .devices
        .iter()
        .filter(|device| device.version.as_str().starts_with("6."))
    {
        let position = |path| {
            device
                .bootstrap
                .iter()
                .position(|command| command.command == path)
                .unwrap_or_else(|| panic!("{} lacks {path}", device.version.as_str()))
        };
        assert!(position("/dude/set") < position("/dude/print"));
        assert!(position("/dude/print") < position("/ip/pool/add"));
        let readiness = device.bootstrap[position("/dude/print")].expectation.as_ref().unwrap();
        assert_eq!(readiness.values.get("status").map(String::as_str), Some("running"));
        assert_eq!(readiness.within_seconds, 60);
        assert!(position("/dude/device-type/print") < position("/ip/pool/add"));
        let peer_add = position("/ip/ipsec/peer/add");
        let peer_set = position("/ip/ipsec/peer/set");
        assert!(
            position("/certificate/sign-certificate-request") < peer_add,
            "{}",
            device.name
        );
        assert!(peer_add < peer_set, "{}", device.name);
        assert!(
            position("/tool/bandwidth-test") < position("/ip/proxy/access/add"),
            "{}",
            device.name
        );
        assert!(position("/tool/fetch") < position("/ip/pool/add"), "{}", device.name);
    }
}

#[test]
fn v7_ipv6_firewall_variants_are_seeded_on_every_supported_release() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        for menu in ["filter", "mangle", "nat", "raw"] {
            let path = format!("/ipv6/firewall/{menu}");
            let adds = device
                .bootstrap
                .iter()
                .filter(|command| command.command == format!("{path}/add"))
                .count();
            if device.version.as_str().starts_with("7.") {
                let expected_adds = if device.name == "R01" && menu == "mangle" { 4 } else { 3 };
                assert_eq!(
                    adds,
                    expected_adds,
                    "{} needs two {path} rows and one reset row",
                    device.version.as_str()
                );
                for leaf in ["enable", "disable", "unset", "set", "reset"] {
                    assert!(
                        device
                            .bootstrap
                            .iter()
                            .any(|command| command.command == format!("{path}/{leaf}")),
                        "{} lacks {path}/{leaf}",
                        device.version.as_str()
                    );
                }
            } else {
                assert_eq!(adds, 0, "{} has unsupported {path} rows", device.version.as_str());
            }
        }
    }
}

#[test]
fn v7_ipv6_dhcp_client_mutations_are_seeded_on_every_supported_release() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let path = "/ipv6/dhcp-client";
        let adds = device
            .bootstrap
            .iter()
            .filter(|command| command.command == format!("{path}/add"))
            .count();
        if device.version.as_str().starts_with("7.") {
            assert_eq!(
                adds,
                4,
                "{} needs three field-variant clients and a reset client",
                device.version.as_str()
            );
            let add_fields = device
                .bootstrap
                .iter()
                .filter(|command| command.command == format!("{path}/add"))
                .flat_map(|command| command.attributes.iter().map(|attribute| attribute.key.as_str()))
                .collect::<BTreeSet<_>>();
            for field in [
                "custom-duid",
                "rapid-commit",
                "use-interface-duid",
                "custom-iana-id",
                "custom-iapd-id",
                "default-route-distance",
                "dhcp-options",
                "prefix-address-lists",
                "script",
            ] {
                assert!(
                    add_fields.contains(field),
                    "{} lacks {path} field {field}",
                    device.version.as_str()
                );
            }
            for leaf in ["enable", "disable", "reset", "remove"] {
                assert!(
                    device
                        .bootstrap
                        .iter()
                        .any(|command| command.command == format!("{path}/{leaf}")),
                    "{} lacks {path}/{leaf}",
                    device.version.as_str()
                );
            }
        } else {
            assert_eq!(adds, 0, "{} has unsupported {path} rows", device.version.as_str());
        }
    }
}

#[test]
fn v7_wifi_controller_profiles_have_populated_readbacks_without_radio_hardware() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        for menu in [
            "aaa",
            "access-list",
            "channel",
            "configuration",
            "datapath",
            "interworking",
            "provisioning",
            "security",
            "security/multi-passphrase",
            "steering",
        ] {
            let path = format!("/interface/wifi/{menu}");
            let added = device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{path}/add"));
            let asserted = device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{path}/print") && step.expectation.is_some());
            assert_eq!(
                added,
                device.version.as_str().starts_with("7."),
                "{} {path}",
                device.version.as_str()
            );
            assert_eq!(asserted, added, "{} needs {path} readback", device.version.as_str());
            if added && matches!(menu, "aaa" | "steering" | "interworking") {
                assert!(
                    device.bootstrap.iter().any(|step| {
                        step.command == format!("{path}/print")
                            && step.expectation.as_ref().is_some_and(|expectation| {
                                expectation.fields.iter().any(|field| field == "disabled")
                                    && expectation.values.get("disabled").is_some_and(|value| value == "true")
                            })
                    }),
                    "{} needs the disabled {path} profile state",
                    device.version.as_str()
                );
            }
        }
        let network = device
            .bootstrap
            .iter()
            .any(|step| step.command == "/interface/wifi/network/add");
        let supported = device.version.as_str().starts_with("7.")
            && !matches!(device.version.as_str(), "7.20.7" | "7.20.8" | "7.21.4" | "7.21.5");
        assert_eq!(
            network,
            supported,
            "{} Wi-Fi network availability",
            device.version.as_str()
        );
    }
}

#[test]
fn v7_routing_software_profiles_have_populated_readbacks() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        for menu in [
            "/routing/filter/community-list",
            "/routing/filter/community-large-list",
            "/routing/filter/community-ext-list",
            "/routing/bfd/configuration",
            "/routing/rip/instance",
            "/routing/rip/interface-template",
            "/routing/igmp-proxy/interface",
        ] {
            let added = device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{menu}/add"));
            let asserted = device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{menu}/print") && step.expectation.is_some());
            assert_eq!(
                added,
                device.version.as_str().starts_with("7."),
                "{} {menu}",
                device.version.as_str()
            );
            assert_eq!(asserted, added, "{} needs {menu} readback", device.version.as_str());
        }
    }
}

#[test]
fn v6_routing_and_mpls_rows_have_populated_readbacks() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        for menu in [
            "/routing/ospf/network",
            "/routing/rip/network",
            "/routing/bgp/network",
            "/routing/bgp/aggregate",
            "/routing/rip/interface",
            "/routing/ospf/interface",
            "/routing/ospf/nbma-neighbor",
            "/mpls/ldp/interface",
            "/mpls/ldp/accept-filter",
            "/mpls/ldp/advertise-filter",
            "/routing/rip/neighbor",
            "/routing/ospf/area/range",
            "/routing/mme/interface",
            "/routing/mme/network",
            "/ip/dhcp-server/vendor-class-id",
            "/routing/bgp/instance/vrf",
            "/interface/vpls",
            "/ip/packing",
            "/routing/ospf/sham-link",
            "/interface/dot1x/server",
        ] {
            let added = device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{menu}/add"));
            let asserted = device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{menu}/print") && step.expectation.is_some());
            let expected = device.version.as_str().starts_with("6.")
                || matches!(
                    menu,
                    "/routing/ospf/area/range"
                        | "/mpls/ldp/interface"
                        | "/mpls/ldp/accept-filter"
                        | "/mpls/ldp/advertise-filter"
                        | "/interface/vpls"
                        | "/ip/packing"
                        | "/interface/dot1x/server"
                );
            assert_eq!(added, expected, "{} {menu}", device.version.as_str());
            let operational_v7 = device.version.as_str().starts_with("7.")
                && matches!(menu, "/routing/rip/interface" | "/routing/ospf/interface");
            assert_eq!(
                asserted,
                added || operational_v7,
                "{} needs {menu} readback",
                device.version.as_str()
            );
        }
    }
}

#[test]
fn v7_ipv6_dhcp_server_and_relay_are_seeded_on_every_supported_release() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        for menu in ["server", "relay"] {
            let path = format!("/ipv6/dhcp-{menu}");
            let commands = device
                .bootstrap
                .iter()
                .map(|entry| entry.command.as_str())
                .collect::<BTreeSet<_>>();
            if device.version.as_str().starts_with("7.") {
                for leaf in ["add", "print", "enable", "disable", "set", "reset", "remove"] {
                    assert!(
                        commands.contains(format!("{path}/{leaf}").as_str()),
                        "{} lacks {path}/{leaf}",
                        device.version.as_str()
                    );
                }
            } else {
                assert!(
                    !commands.contains(format!("{path}/add").as_str()),
                    "{} has unsupported {path}/add",
                    device.version.as_str()
                );
            }
        }
    }
}

#[test]
fn v7_ipv6_dhcp_binding_mutations_are_seeded_on_every_supported_release() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let path = "/ipv6/dhcp-server/binding";
        let commands = device
            .bootstrap
            .iter()
            .map(|entry| entry.command.as_str())
            .collect::<BTreeSet<_>>();
        if device.version.as_str().starts_with("7.") {
            for leaf in ["add", "print", "enable", "disable", "set", "reset", "remove"] {
                assert!(
                    commands.contains(format!("{path}/{leaf}").as_str()),
                    "{} lacks {path}/{leaf}",
                    device.version.as_str()
                );
            }
        } else {
            assert!(
                !commands.contains(format!("{path}/add").as_str()),
                "{} has unsupported {path}/add",
                device.version.as_str()
            );
        }
    }
}

#[test]
fn v7_ipv6_dhcp_option_fixtures_follow_command_availability() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        let commands = device
            .bootstrap
            .iter()
            .map(|entry| entry.command.as_str())
            .collect::<BTreeSet<_>>();
        for path in [
            "/ipv6/dhcp-client/option",
            "/ipv6/dhcp-server/option",
            "/ipv6/dhcp-server/option/sets",
        ] {
            assert_eq!(
                commands.contains(format!("{path}/add").as_str()),
                device.version.as_str().starts_with("7."),
                "{} {path}/add availability differs from fixture",
                device.version.as_str()
            );
            assert_eq!(
                commands.contains(format!("{path}/print").as_str()),
                device.version.as_str().starts_with("7."),
                "{} {path}/print availability differs from fixture",
                device.version.as_str()
            );
        }
        let supports_relay_option =
            device.version.as_str().starts_with("7.") && !["7.20.7", "7.20.8"].contains(&device.version.as_str());
        assert_eq!(
            commands.contains("/ipv6/dhcp-relay/option/add"),
            supports_relay_option,
            "{} relay option fixture differs from command availability",
            device.version.as_str()
        );
        assert_eq!(
            commands.contains("/ipv6/dhcp-relay/option/print"),
            supports_relay_option,
            "{} relay option readback differs from command availability",
            device.version.as_str()
        );
        let supports_option_set_comment = device.version.as_str().starts_with("7.")
            && device
                .version
                .as_str()
                .split('.')
                .nth(1)
                .unwrap()
                .parse::<u8>()
                .unwrap()
                >= 23;
        assert_eq!(
            commands.contains("/ipv6/dhcp-server/option/sets/set"),
            supports_option_set_comment,
            "{} option-set comment fixture differs from command availability",
            device.version.as_str()
        );
    }
}

#[test]
fn v7_named_ovpn_server_is_seeded_on_every_release() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in &scenario.devices {
        for path in [
            "/interface/ovpn-server/server/add",
            "/interface/ovpn-server/server/print",
        ] {
            assert_eq!(
                device.bootstrap.iter().any(|entry| entry.command == path),
                device.version.as_str().starts_with("7."),
                "{} {path} availability differs from fixture",
                device.version.as_str()
            );
        }
        let supports_ipv6_route_push =
            device.version.as_str().starts_with("7.") && !["7.20.7", "7.20.8"].contains(&device.version.as_str());
        assert_eq!(
            device
                .bootstrap
                .iter()
                .any(|entry| entry.command == "/interface/ovpn-server/server/set"),
            supports_ipv6_route_push,
            "{} OpenVPN IPv6 route-push fixture differs from command availability",
            device.version.as_str()
        );
    }
}

#[test]
fn linked_v7_routers_exercise_a_populated_ipv6_connection() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for (router, required) in [
        (
            "R01",
            &[
                "/ip/firewall/connection/tracking/set",
                "/ipv6/address/add",
                "/tool/ping",
                "/ipv6/firewall/connection/print",
            ][..],
        ),
        (
            "R02",
            &["/ip/firewall/connection/tracking/set", "/ipv6/address/add"][..],
        ),
    ] {
        let device = scenario.devices.iter().find(|device| device.name == router).unwrap();
        for command in required {
            assert!(
                device.bootstrap.iter().any(|entry| entry.command == *command),
                "{router} lacks {command}"
            );
        }
    }
}
