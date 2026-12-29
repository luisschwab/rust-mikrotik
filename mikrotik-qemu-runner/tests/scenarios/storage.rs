// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn every_catalog_version_asserts_disabled_firewall_matchers_and_action_outputs() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for guest in scenario.devices {
        for comment in [
            "audit-field-matchers",
            "audit-field-icmp",
            "audit-field-dscp",
            "audit-field-priority",
            "audit-field-routing",
            "audit-field-interface-list",
            "audit-field-orphan",
        ] {
            let configured = guest
                .bootstrap
                .iter()
                .find(|step| {
                    step.command.ends_with("/add")
                        && step
                            .attributes
                            .iter()
                            .any(|attribute| attribute.key == "comment" && attribute.value.as_deref() == Some(comment))
                })
                .unwrap_or_else(|| panic!("{} lacks {comment}", guest.version.as_str()));
            assert!(
                configured
                    .attributes
                    .iter()
                    .any(|attribute| attribute.key == "disabled" && attribute.value.as_deref() == Some("yes"))
            );
            assert!(
                guest
                    .bootstrap
                    .iter()
                    .any(|step| step.expectation.as_ref().is_some_and(|expectation| {
                        expectation.count == 1
                            && expectation.select.get("comment").is_some_and(|value| value == comment)
                            && expectation.values.get("disabled").is_some_and(|value| value == "true")
                    }))
            );
        }
    }
}

#[test]
fn every_version_resolves_ipsec_peer_ids_and_checks_empty_timeout_addresses() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        assert!(device.bootstrap.iter().any(|step| {
            step.command == "/ip/ipsec/peer/set"
                && step.target.as_ref().is_some_and(|target| {
                    target.command == "/ip/ipsec/peer/print"
                        && target.select.get("name").is_some_and(|name| name == "audit-peer")
                })
        }));
        let timeout = device
            .bootstrap
            .iter()
            .find_map(|step| {
                (step.command == "/tool/traceroute")
                    .then_some(step.expectation.as_ref())
                    .flatten()
                    .filter(|expectation| expectation.select.get("last").is_some_and(|last| last == "timeout"))
            })
            .unwrap();
        assert_eq!(timeout.values["address"], "");
        assert!(!timeout.absent_fields.iter().any(|field| field == "address"));
    }
}

#[test]
fn every_version_stress_router_formats_only_distinct_factory_media_and_preserves_its_peer() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    assert_eq!(scenario.devices.len(), ROUTEROS_VERSIONS.len());
    for device in scenario.devices {
        assert_eq!(
            device
                .owned_disks()
                .iter()
                .map(|size| size.size_mib())
                .collect::<Vec<_>>(),
            [64, 96]
        );
        let legacy = device.version.as_str().starts_with("6.");
        let command = if legacy { "/disk/format-drive" } else { "/disk/format" };
        let formats = device
            .bootstrap
            .iter()
            .enumerate()
            .filter(|(_, step)| step.command == command)
            .collect::<Vec<_>>();
        // Legacy ejection has no rescan; the disposable target is reformatted during cleanup.
        assert_eq!(formats.len(), if legacy { 2 } else { 1 });
        let (index, format) = formats[0];
        let filesystem = if legacy { "ext3" } else { "ext4" };
        assert!(
            format
                .attributes
                .iter()
                .any(|attribute| attribute.key == "file-system" && attribute.value.as_deref() == Some(filesystem))
        );
        if legacy {
            assert!(format.attribute_sources.iter().any(|source| {
                source.argument == "number"
                    && source.field == ".id"
                    && source.command == "/disk/print"
                    && source.select.get("disk").map(String::as_str) == Some("QEMU HARDDISK")
                    && source.select.get("size").map(String::as_str) == Some("67108864")
                    && source.select.get("type").map(String::as_str) == Some("unknown")
            }));
        } else {
            let target = format.target.as_ref().unwrap();
            assert_eq!(target.command, "/disk/print");
            assert_eq!(target.select.get("serial").map(String::as_str), Some("audit-data-0"));
            assert_eq!(target.select.get("size").map(String::as_str), Some("67108864"));
        }
        let starting = &device.bootstrap[..index];
        assert!(starting.iter().any(|step| step.command == "/disk/print"
            && step.expectation.as_ref().is_some_and(|expect| {
                expect.count == 1
                    && if legacy {
                        expect.select.get("size").map(String::as_str) == Some("67108864")
                            && expect.select.get("type").map(String::as_str) == Some("unknown")
                    } else {
                        expect.select.get("serial").map(String::as_str) == Some("audit-data-0")
                            && expect.values.get("fs").map(String::as_str) == Some("-")
                            && expect.values.get("mounted").map(String::as_str) == Some("false")
                    }
            })));
        let following = &device.bootstrap[index + 1..];
        assert!(following.iter().any(|step| step.command == "/disk/print"
            && step.expectation.as_ref().is_some_and(|expect| {
                expect.count == 1
                    && expect
                        .values
                        .get(if legacy { "type" } else { "fs" })
                        .map(String::as_str)
                        == Some(filesystem)
            })));
        assert!(following.iter().any(|step| step.command == "/disk/print"
            && step.expectation.as_ref().is_some_and(|expect| {
                expect.count == 1
                    && if legacy {
                        expect.select.get("size").map(String::as_str) == Some("100663296")
                            && expect.values.get("type").map(String::as_str) == Some("unknown")
                    } else {
                        expect.select.get("serial").map(String::as_str) == Some("audit-data-1")
                            && expect.values.get("size").map(String::as_str) == Some("100663296")
                            && expect.values.get("fs").map(String::as_str) == Some("-")
                            && expect.values.get("mounted").map(String::as_str) == Some("false")
                    }
            })));
    }
}

#[test]
fn every_v7_storage_reset_has_positive_counter_preconditions_and_selected_postconditions() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let resets = device
            .bootstrap
            .iter()
            .enumerate()
            .filter(|(_, step)| step.command == "/disk/reset-counters")
            .collect::<Vec<_>>();
        if device.version.as_str().starts_with("6.") {
            assert!(resets.is_empty());
            continue;
        }
        assert_eq!(resets.len(), 1);
        let (index, reset) = resets[0];
        let target = reset.target.as_ref().unwrap();
        assert_eq!(target.command, "/disk/print");
        assert_eq!(target.select.get("serial").map(String::as_str), Some("audit-data-0"));
        let before = device.bootstrap[..index]
            .iter()
            .rev()
            .find_map(|step| {
                (step.command == "/disk/print")
                    .then_some(step.expectation.as_ref())
                    .flatten()
            })
            .unwrap();
        for field in ["write-ops", "write-bytes"] {
            assert!(before.positive_fields.iter().any(|positive| positive == field));
        }
        let after = device.bootstrap[index + 1].expectation.as_ref().unwrap();
        assert_eq!(after.select.get("serial").map(String::as_str), Some("audit-data-0"));
        for field in ["write-ops", "write-bytes"] {
            assert_eq!(after.values.get(field).map(String::as_str), Some("0"));
        }
        assert_eq!(after.values.get("fs").map(String::as_str), Some("ext4"));
    }
}

#[test]
fn every_v7_disk_benchmark_samples_a_blank_owned_peer_and_requires_positive_io() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let tests = device
            .bootstrap
            .iter()
            .filter(|step| step.command == "/disk/test")
            .collect::<Vec<_>>();
        if device.version.as_str().starts_with("6.") {
            assert!(tests.is_empty());
            continue;
        }
        assert_eq!(tests.len(), 1);
        let test = tests[0];
        let sample = test.sample.unwrap();
        assert_eq!(sample.seconds(), 20);
        assert_eq!(sample.max_rows().get(), 8);
        let source = &test.attribute_sources[0];
        assert_eq!(source.argument, "disk");
        assert_eq!(source.command, "/disk/print");
        assert_eq!(source.field, ".id");
        for (field, value) in [
            ("serial", "audit-data-1"),
            ("size", "100663296"),
            ("fs", "-"),
            ("mounted", "false"),
        ] {
            assert_eq!(source.select.get(field).map(String::as_str), Some(value));
        }
        for (key, value) in [
            ("direction", "read"),
            ("thread-count", "1"),
            ("pattern", "random"),
            ("type", "device"),
        ] {
            assert!(
                test.attributes
                    .iter()
                    .any(|attribute| attribute.key == key && attribute.value.as_deref() == Some(value))
            );
        }
        let expected = test.expectation.as_ref().unwrap();
        assert!(expected.at_least);
        assert_eq!(expected.count, 1);
        assert_eq!(expected.select.get("seq").map(String::as_str), Some("0"));
        for field in ["bytes", "iops", "rate"] {
            assert!(expected.positive_fields.iter().any(|positive| positive == field));
        }
    }
}

#[test]
fn storage_trim_matches_native_version_support_and_waits_for_real_discard() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    let mut supported = 0;
    for device in scenario.devices {
        let version = device.version.as_str();
        let trims = device
            .bootstrap
            .iter()
            .enumerate()
            .filter(|(_, step)| step.command == "/disk/trim")
            .collect::<Vec<_>>();
        if version.starts_with("6.") || matches!(version, "7.20.7" | "7.20.8" | "7.21.4" | "7.21.5") {
            assert!(trims.is_empty(), "native trim is unsupported on {version}");
            continue;
        }
        supported += 1;
        assert_eq!(trims.len(), 1);
        let (index, trim) = trims[0];
        let target = trim.target.as_ref().unwrap();
        for (field, value) in [("serial", "audit-data-0"), ("size", "67108864"), ("fs", "ext4")] {
            assert_eq!(target.select.get(field).map(String::as_str), Some(value));
        }
        let observed = device.bootstrap[index + 1].expectation.as_ref().unwrap();
        assert_eq!(observed.within_seconds, 10);
        for field in ["discard-ops", "discard-bytes"] {
            assert!(observed.positive_fields.iter().any(|name| name == field));
        }
        let peer = device.bootstrap[index + 2].expectation.as_ref().unwrap();
        assert_eq!(peer.select.get("serial").map(String::as_str), Some("audit-data-1"));
        assert_eq!(peer.values.get("fs").map(String::as_str), Some("-"));
    }
    assert_eq!(supported, 22);
}

#[test]
fn every_storage_ejection_targets_owned_media_and_restores_a_populated_filesystem() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let legacy = device.version.as_str().starts_with("6.");
        let path = if legacy { "/disk/eject-drive" } else { "/disk/eject" };
        let ejects = device
            .bootstrap
            .iter()
            .enumerate()
            .filter(|(_, step)| step.command == path)
            .collect::<Vec<_>>();
        assert_eq!(ejects.len(), 1);
        let (index, eject) = ejects[0];
        if legacy {
            let selector = &eject.attribute_sources[0];
            assert_eq!(selector.argument, "number");
            assert_eq!(selector.select.get("size").map(String::as_str), Some("67108352"));
            assert_eq!(selector.select.get("type").map(String::as_str), Some("ext3"));
            let raw = device.bootstrap[index + 1].expectation.as_ref().unwrap();
            assert_eq!(raw.select.get("size").map(String::as_str), Some("67108864"));
            assert_eq!(raw.values.get("type").map(String::as_str), Some("unknown"));
            assert!(
                device.bootstrap[index + 1..]
                    .iter()
                    .any(|step| step.command == "/disk/format-drive")
            );
            assert!(!device.bootstrap.iter().any(|step| step.command == "/disk/scan"));
        } else {
            let target = eject.target.as_ref().unwrap();
            assert_eq!(target.select.get("serial").map(String::as_str), Some("audit-data-0"));
            assert_eq!(target.select.get("fs").map(String::as_str), Some("ext4"));
            let inactive = device.bootstrap[index + 1].expectation.as_ref().unwrap();
            assert_eq!(inactive.values.get("empty").map(String::as_str), Some("true"));
            assert_eq!(inactive.values.get("block-device").map(String::as_str), Some("false"));
            for field in ["serial", "size", "model"] {
                assert!(inactive.absent_fields.iter().any(|absent| absent == field));
            }
            assert_eq!(device.bootstrap[index + 3].command, "/disk/scan");
            let restored = device.bootstrap[index + 4].expectation.as_ref().unwrap();
            assert_eq!(restored.within_seconds, 10);
            assert_eq!(restored.values.get("fs").map(String::as_str), Some("ext4"));
            assert_eq!(restored.values.get("mounted").map(String::as_str), Some("true"));
        }
        let peer = device.bootstrap[index + 2].expectation.as_ref().unwrap();
        assert_eq!(peer.count, 1);
        assert_eq!(
            peer.select
                .get(if legacy { "size" } else { "serial" })
                .map(String::as_str),
            Some(if legacy { "100663296" } else { "audit-data-1" })
        );
    }
}

#[test]
fn native_scan_layouts_cover_older_v7_nvme_and_newer_sata_without_losing_health_fields() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let nvme = matches!(device.version.as_str(), "7.20.7" | "7.20.8");
        assert_eq!(device.owned_disk_bus() == OwnedDiskBus::Nvme, nvme);
        if device.version.as_str().starts_with("6.") {
            continue;
        }
        let slot = if nvme { "nvme1" } else { "sata1" };
        let monitor = device
            .bootstrap
            .iter()
            .find(|step| step.command == "/disk/monitor-traffic")
            .unwrap();
        assert_eq!(
            monitor
                .expectation
                .as_ref()
                .unwrap()
                .values
                .get("slot")
                .map(String::as_str),
            Some(slot)
        );
        let eject = device
            .bootstrap
            .iter()
            .position(|step| step.command == "/disk/eject")
            .unwrap();
        assert_eq!(
            device.bootstrap[eject + 1]
                .expectation
                .as_ref()
                .unwrap()
                .select
                .get("slot")
                .map(String::as_str),
            Some(slot)
        );
        if nvme {
            let health = device
                .bootstrap
                .iter()
                .filter_map(|step| step.expectation.as_ref())
                .find(|expect| expect.fields.iter().any(|field| field == "critical-warning"))
                .unwrap();
            for field in [
                "temperature",
                "host-read-bytes",
                "host-write-cmds",
                "unrecovered-integrity-errors",
                "power-on-time",
            ] {
                assert!(health.fields.iter().any(|observed| observed == field));
            }
        }
    }
}
