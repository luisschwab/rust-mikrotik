// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn qkd_profiles_keep_software_settings_disabled_only_on_supported_catalog_releases() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    let mut supported = 0;
    for device in scenario.devices {
        let version = device.version.as_str();
        let minor = version.split('.').nth(1).unwrap().parse::<u8>().unwrap();
        // Native catalog evidence: introduced in 7.21 and removed from 7.24 CHR.
        let available = version.starts_with("7.") && (21..=23).contains(&minor);
        let step = device
            .bootstrap
            .iter()
            .find(|step| step.command == "/ip/ipsec/key/qkd/print");
        assert_eq!(
            step.is_some(),
            available,
            "native QKD availability differs on {version}"
        );
        if let Some(step) = step {
            supported += 1;
            let expected = step.expectation.as_ref().unwrap();
            assert_eq!(expected.count, 1);
            for (field, value) in [("enabled", "false"), ("cache-size", "4"), ("key-size", "256")] {
                assert_eq!(expected.values.get(field).map(String::as_str), Some(value));
            }
            assert!(device.bootstrap.iter().all(|step| {
                !["get-key", "get-key-cached", "get-key-with-ids"]
                    .iter()
                    .any(|operation| step.command == format!("/ip/ipsec/key/qkd/{operation}"))
            }));
        }
    }
    assert_eq!(supported, 13);
}

#[test]
fn legacy_static_host_unset_stress_keeps_the_observable_vid_and_peer() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let unsets = device
            .bootstrap
            .iter()
            .filter(|step| {
                step.command == "/interface/bridge/host/unset"
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "value-name" && attribute.value.as_deref() == Some("vid"))
            })
            .count();
        assert_eq!(
            unsets,
            if device.version.as_str().starts_with("6.") {
                2
            } else {
                0
            }
        );
        if unsets == 0 {
            continue;
        }
        let getters = device
            .bootstrap
            .iter()
            .filter(|step| {
                step.command == "/interface/bridge/host/get"
                    && step
                        .expectation
                        .as_ref()
                        .is_some_and(|expect| expect.values.get("ret").map(String::as_str) == Some("4092"))
                    && step
                        .attribute_sources
                        .iter()
                        .any(|source| source.argument == "number" && source.field == ".id")
            })
            .count();
        assert_eq!(getters, 2);
        assert!(device.bootstrap.iter().any(|step| {
            step.command == "/interface/bridge/host/print"
                && step.expectation.as_ref().is_some_and(|expect| {
                    expect.select.get("mac-address").map(String::as_str) == Some("02:54:00:00:91:32")
                        && expect.values.get("vid").map(String::as_str) == Some("4089")
                        && expect.values.get("disabled").map(String::as_str) == Some("true")
                        && expect.values.get("dynamic").map(String::as_str) == Some("false")
                })
        }));
    }
}

#[test]
fn legacy_clears_have_nondefault_readback_clear_and_restore_assertions() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        for (menu, field) in [
            ("/routing/bgp/peer", "max-prefix-limit"),
            ("/ip/route/vrf", "export-route-targets"),
            ("/interface/vpls/bgp-vpls", "export-route-targets"),
            ("/interface/vpls/cisco-bgp-vpls", "export-route-targets"),
            ("/routing/filter", "prefix"),
            ("/routing/prefix-lists", "prefix-length"),
            ("/ip/upnp/interfaces", "forced-ip"),
            ("/caps-man/access-list", "vlan-id"),
            ("/caps-man/interface", "channel.frequency"),
            ("/tool/traffic-generator/raw-packet-template", "port"),
            ("/tool/traffic-generator/stream", "port"),
        ] {
            let clearing = device.bootstrap.iter().enumerate().find(|(_, step)| {
                step.command == format!("{menu}/unset")
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "value-name" && attribute.value.as_deref() == Some(field))
            });
            assert_eq!(clearing.is_some(), device.version.as_str().starts_with("6."));
            if let Some((index, step)) = clearing {
                let select = &step.target.as_ref().unwrap().select;
                let before = device.bootstrap[index - 1].expectation.as_ref().unwrap();
                assert_eq!(&before.select, select);
                assert!(before.values.get(field).is_some_and(|value| !value.is_empty()));
                let after = device.bootstrap[index + 1].expectation.as_ref().unwrap();
                assert_eq!(&after.select, select);
                assert!(after.absent_fields.iter().any(|absent| absent == field));
                assert_eq!(
                    after
                        .values
                        .get("disabled")
                        .or_else(|| after.values.get("dynamic"))
                        .map(String::as_str),
                    Some(if menu.ends_with("raw-packet-template") {
                        "false"
                    } else {
                        "true"
                    })
                );
                let restored = device.bootstrap[index + 3].expectation.as_ref().unwrap();
                assert_eq!(&restored.select, select);
                assert_eq!(restored.values.get(field), before.values.get(field));
            }
        }
    }
}

#[test]
fn routing_and_wifi_optional_fields_have_version_scoped_stress_transitions() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        for (menu, field) in [
            ("/interface/wifi/network", "beacon-interval"),
            ("/ipv6/dhcp-client", "custom-iapd-id"),
            ("/interface/wifi/access-list", "allow-signal-out-of-range"),
            ("/interface/wifi/provisioning", "identity-regexp"),
            ("/interface/wifi/security/multi-passphrase", "vlan-id"),
            ("/routing/isis/instance", "l1.lsp-max-size"),
            ("/routing/bgp/template", "hold-time"),
            ("/routing/bgp/connection", "hold-time"),
        ] {
            let clearing = device.bootstrap.iter().enumerate().find(|(_, step)| {
                step.command == format!("{menu}/unset")
                    && step
                        .attributes
                        .iter()
                        .any(|attribute| attribute.key == "value-name" && attribute.value.as_deref() == Some(field))
            });
            let available = if menu == "/interface/wifi/network" {
                ["7.22", "7.23", "7.24", "7.25"]
                    .iter()
                    .any(|release| device.version.as_str().starts_with(release))
            } else {
                device.version.as_str().starts_with("7.")
            };
            assert_eq!(clearing.is_some(), available);
            if let Some((index, step)) = clearing {
                let select = &step.target.as_ref().unwrap().select;
                assert!(device.bootstrap[..index].iter().any(|step| {
                    step.command == format!("{menu}/set")
                        && step.attributes.iter().any(|attribute| attribute.key == field)
                        && step.target.as_ref().is_some_and(|target| &target.select == select)
                }));
                assert!(device.bootstrap[index + 1..].iter().any(|step| {
                    step.command == format!("{menu}/print")
                        && step.expectation.as_ref().is_some_and(|expected| {
                            &expected.select == select
                                && expected.absent_fields.iter().any(|absent| absent == field)
                                && expected.values.get("disabled").map(String::as_str) == Some("true")
                        })
                }));
            }
        }
    }
}

#[test]
fn dhcp_nd_stress_profiles_pin_release_local_mutations_and_noops() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let legacy = device.version.as_str().starts_with("6.");
        let lease = device
            .bootstrap
            .iter()
            .find(|step| step.command == "/ip/dhcp-server/lease/unset");
        assert_eq!(lease.is_some(), !legacy);
        let relay = device
            .bootstrap
            .iter()
            .find(|step| step.command == "/ip/dhcp-relay/unset");
        assert_eq!(relay.is_some(), legacy);
        let ignored_comment = device.bootstrap.iter().any(|step| step.command == "/ipv6/nd/comment");
        assert_eq!(ignored_comment, !legacy);
        let dns = device.bootstrap.iter().any(|step| step.command == "/ipv6/nd/unset");
        assert_eq!(
            dns,
            ["7.23", "7.24", "7.25"]
                .iter()
                .any(|release| device.version.as_str().starts_with(release))
        );
        let prefixes = device.bootstrap.iter().find(|step| {
            step.command == "/ipv6/nd/get"
                && step
                    .attributes
                    .iter()
                    .any(|attribute| attribute.key == "value-name" && attribute.value.as_deref() == Some("pref64"))
        });
        assert_eq!(prefixes.is_some(), !legacy);
        if let Some(step) = prefixes {
            assert_eq!(
                step.expectation.as_ref().unwrap().values.get("ret").map(String::as_str),
                Some("64:ff9b::/96;2001:db8:64::/64")
            );
        }
        let cleared = if legacy {
            "relay-info-remote-id"
        } else {
            "allow-dual-stack-queue"
        };
        assert!(device.bootstrap.iter().any(|step| {
            step.expectation
                .as_ref()
                .is_some_and(|expected| expected.absent_fields.iter().any(|field| field == cleared))
        }));
    }
}

#[test]
fn qkd_tls_manifest_matches_supported_stress_guests_exactly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios");
    let stress = ScenarioConfig::read(root.join("version-stress-test.toml")).unwrap();
    let tls = ScenarioConfig::read(root.join("qkd-tls.toml")).unwrap();
    let expected = stress
        .devices
        .iter()
        .filter(|device| {
            device
                .bootstrap
                .iter()
                .any(|command| command.command == "/ip/ipsec/key/qkd/set")
        })
        .map(|device| device.version)
        .collect::<BTreeSet<_>>();
    let actual = tls.devices.iter().map(|device| device.version).collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
    assert_eq!(tls.devices.len(), actual.len());
    assert_eq!(actual.len(), 13);
    assert!(tls.links.is_empty());
}

#[test]
fn stored_key_profiles_check_presence_flags_and_resolve_public_file_ids_on_every_release() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let menu = if device.version.as_str().starts_with("6.") {
            "/ip/ipsec/key"
        } else {
            "/ip/ipsec/key/rsa"
        };
        assert!(
            device
                .bootstrap
                .iter()
                .any(|step| step.command == format!("{menu}/generate-key"))
        );
        for private in ["true", "false"] {
            assert!(
                device
                    .bootstrap
                    .iter()
                    .any(|step| step.command == format!("{menu}/print")
                        && step.expectation.as_ref().is_some_and(|expected| expected.count == 1
                            && expected.values.get("private-key").is_some_and(|value| value == private)
                            && expected.values.get("key-size").is_some_and(|value| value == "2048")))
            );
        }
        let import = device
            .bootstrap
            .iter()
            .find(|step| step.command == format!("{menu}/import"))
            .unwrap();
        assert!(import.attribute_sources.iter().any(|source| {
            source.argument == "file-name"
                && source.command == "/file/print"
                && source.field == ".id"
                && source
                    .select
                    .get("name")
                    .is_some_and(|name| name == "audit-stress-rsa-public")
        }));
        let version = device.version.as_str();
        let supports_psk = version.starts_with("7.") && version.split('.').nth(1).unwrap().parse::<u8>().unwrap() >= 21;
        let psk = device
            .bootstrap
            .iter()
            .find(|step| step.command == "/ip/ipsec/key/psk/add");
        assert_eq!(psk.is_some(), supports_psk);
        if let Some(psk) = psk {
            let key = psk
                .attributes
                .iter()
                .find(|attribute| attribute.key == "key")
                .unwrap()
                .value
                .as_ref()
                .unwrap();
            assert_eq!(key.len(), 512, "legacy minimum is 256 decoded bytes");
            assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
    }
}
