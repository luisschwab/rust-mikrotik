// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn every_version_populates_the_configured_api_families() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let commands = device
            .bootstrap
            .iter()
            .map(|command| command.command.as_str())
            .collect::<BTreeSet<_>>();
        for required in [
            "/system/identity/get",
            "/interface/bridge/add",
            "/interface/bridge/filter/add",
            "/interface/bridge/filter/set",
            "/interface/bridge/filter/enable",
            "/interface/bridge/filter/disable",
            "/interface/bridge/filter/remove",
            "/interface/bridge/port/add",
            "/interface/bridge/host/add",
            "/interface/bridge/vlan/add",
            "/interface/vlan/add",
            "/interface/list/member/add",
            "/ip/arp/add",
            "/ip/dhcp-server/add",
            "/ip/dhcp-server/lease/add",
            "/ip/dhcp-client/add",
            "/ip/dns/static/add",
            "/ip/route/add",
            "/ip/firewall/filter/add",
            "/ip/firewall/nat/add",
            "/ip/firewall/mangle/add",
            "/ip/firewall/raw/add",
            "/ip/firewall/address-list/add",
            "/ip/ipsec/profile/add",
            "/ip/ipsec/proposal/add",
            "/ip/ipsec/policy/add",
            "/ip/hotspot/profile/add",
            "/ip/hotspot/user/add",
            "/ppp/profile/add",
            "/ppp/secret/add",
            "/ppp/secret/set",
            "/ppp/secret/enable",
            "/ppp/secret/disable",
            "/ppp/secret/comment",
            "/ppp/secret/remove",
            "/queue/type/add",
            "/snmp/community/add",
            "/system/script/add",
            "/system/scheduler/add",
            "/system/logging/action/add",
            "/user/group/add",
            "/user/add",
            "/certificate/add",
            "/tool/romon/port/add",
        ] {
            assert!(
                commands.contains(required),
                "{} {} lacks {required}",
                device.name,
                device.version.as_str()
            );
        }
        let identity_get = device
            .bootstrap
            .iter()
            .find(|command| command.command == "/system/identity/get")
            .expect("identity get is required above");
        assert!(
            identity_get
                .expectation
                .as_ref()
                .is_some_and(|expected| expected.fields.iter().any(|field| field == "ret"))
        );
        assert_version_specific_families(device.version.as_str(), &commands);
    }
}

#[test]
fn every_version_keeps_mutation_postconditions_and_certificate_evidence() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        let assertions = device
            .bootstrap
            .iter()
            .filter_map(|command| command.expectation.as_ref());
        let removals = assertions.clone().filter(|expectation| expectation.count == 0).count();
        let expected_removals = if device.version.as_str().starts_with("7.") {
            61
        } else {
            40
        };
        assert_eq!(
            removals,
            expected_removals,
            "{} lost a mutation case",
            device.version.as_str()
        );
        for field in [
            "fingerprint",
            "serial-number",
            "invalid-before",
            "invalid-after",
            "admin-mac",
        ] {
            assert!(
                assertions
                    .clone()
                    .any(|expectation| expectation.fields.iter().any(|actual| actual == field)),
                "{} lacks a {field} assertion",
                device.version.as_str()
            );
        }
        assert!(
            device
                .bootstrap
                .iter()
                .any(|command| command.command == "/certificate/sign")
        );

        assert!(
            device
                .bootstrap
                .iter()
                .any(|command| command.command == "/system/script/run")
        );
        assert!(device.bootstrap.iter().any(|command| {
            command.command == "/ppp/secret/print"
                && command
                    .expectation
                    .as_ref()
                    .is_some_and(|expectation| expectation.values.get("comment").is_some_and(|value| value == "audit"))
        }));
    }
}

#[test]
fn every_version_keeps_certificate_command_fixtures() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        for command in [
            "/certificate/issued-revoke",
            "/certificate/export-certificate",
            "/certificate/import",
            "/certificate/scep-server/otp/generate",
            "/certificate/scep-server/otp/get",
            "/certificate/scep-server/otp/remove",
            "/certificate/add-scep",
            "/certificate/scep-server/add",
            "/certificate/scep-server/requests/grant",
            "/certificate/scep-server/requests/remove",
            "/certificate/scep-server/ra/add",
            "/certificate/scep-server/ra/set",
            "/certificate/scep-server/ra/enable",
            "/certificate/scep-server/ra/disable",
            "/certificate/scep-server/ra/remove",
            "/certificate/scep-server/get",
            "/certificate/scep-server/requests/get",
            "/certificate/scep-server/ra/get",
            "/certificate/crl/add",
            "/certificate/crl/set",
            "/certificate/crl/get",
            "/certificate/crl/remove",
            "/certificate/create-certificate-request",
            "/certificate/sign-certificate-request",
        ] {
            assert!(
                device.bootstrap.iter().any(|step| step.command == command),
                "{} lacks {command}",
                device.version.as_str()
            );
        }
        for command in [
            "/certificate/scep-server/reset",
            "/certificate/scep-server/ra/reset",
            "/certificate/crl/reset",
        ] {
            assert_eq!(
                device.bootstrap.iter().any(|step| step.command == command),
                device.version.as_str().starts_with("7."),
                "{} has an incorrect reset profile for {command}",
                device.version.as_str()
            );
        }
    }
}

#[test]
fn every_version_keeps_certificate_transition_assertions() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for device in scenario.devices {
        for (command, field, expected) in [
            ("/certificate/crl/print", "revoked", "unknown"),
            ("/certificate/crl/print", "invalid", "true"),
            ("/certificate/scep-server/requests/print", "status", "pending"),
            ("/certificate/scep-server/requests/print", "status", "granted"),
            ("/certificate/print", "status", "idle"),
            ("/certificate/scep-server/ra/print", "disabled", "false"),
            ("/certificate/scep-server/ra/print", "disabled", "true"),
            ("/certificate/scep-server/print", "days-valid", "7"),
            ("/certificate/scep-server/get", "ret", "8"),
            ("/certificate/scep-server/requests/get", "ret", "pending"),
            ("/certificate/scep-server/ra/print", "ra-transaction-lifetime", "1h"),
            ("/certificate/scep-server/ra/get", "ret", "AuditCAIdentity"),
            ("/certificate/scep-server/ra/get", "ret", "02:00:00"),
        ] {
            assert!(
                device.bootstrap.iter().any(|step| step.command == command
                    && step.expectation.as_ref().is_some_and(|expectation| expectation
                        .values
                        .get(field)
                        .is_some_and(|value| value == expected))),
                "{} lacks {command} {field}={expected}",
                device.version.as_str()
            );
        }
    }
}

#[test]
fn stress_log_buffers_have_room_for_bootstrap_and_audit_markers() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for router in scenario.devices {
        for (command, key, action) in [
            ("/system/logging/action/set", "numbers", "memory"),
            ("/system/logging/action/add", "name", "auditmemory"),
        ] {
            let capacity = router
                .bootstrap
                .iter()
                .find(|step| {
                    step.command == command
                        && step
                            .attributes
                            .iter()
                            .any(|attr| attr.key == key && attr.value.as_deref() == Some(action))
                })
                .and_then(|step| step.attributes.iter().find(|attr| attr.key == "memory-lines"))
                .and_then(|attr| attr.value.as_deref()?.parse::<usize>().ok())
                .unwrap();
            // Budget one entry per bootstrap command and two markers per severity.
            assert!(capacity >= router.bootstrap.len() + 8, "{}: {action}", router.name);
        }
    }
}
