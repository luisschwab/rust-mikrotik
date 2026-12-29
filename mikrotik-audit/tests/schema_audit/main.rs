// SPDX-License-Identifier: MIT OR Apache-2.0

//! Live CHR response-field schema audit.

use core::num::NonZeroUsize;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Once;

use mikrotik_audit::schema_audit::CommandEvidenceBaseline;
use mikrotik_audit::schema_audit::CommandEvidenceKind;
use mikrotik_audit::schema_audit::SchemaAuditReport;
use mikrotik_audit::schema_audit::SchemaFieldBaseline;
use mikrotik_audit::schema_audit::availability::audit_empty_unset_schema;
use mikrotik_audit::schema_audit::inventory::CommandExercise;
use mikrotik_audit::schema_audit::menu_batch::MenuBatchOptions;
use mikrotik_audit::schema_audit::menu_batch::MenuFamily;
use mikrotik_audit::schema_audit::menu_batch::audit_menu_batch_schema;
use mikrotik_audit::schema_audit::peers::audit_bgp_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_dhcp_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_dhcpv6_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_diagnostic_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_dns_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_ipsec_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_pppoe_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_sniffer_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_throughput_peer_schema;
use mikrotik_audit::schema_audit::peers::audit_traffic_peer_schema;
use mikrotik_audit::schema_audit::scenario::audit_scenario_schema;
use mikrotik_client::commands::PrintCommand;
use mikrotik_common::logging::init_tracing;
use mikrotik_common::redaction::is_sensitive_key;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_qemu_runner::TrafficGenerationActivation;
use serde::Deserialize;
use tracing::Level;

/// Initialize test logging once per test binary.
static INIT_TRACING: Once = Once::new();

#[derive(Deserialize)]
struct PopulatedEndpointFixture {
    format: u32,
    endpoints: Vec<PopulatedEndpoint>,
}

/// Fields that every cataloged release returns from configured shared rows.
const SHARED_CONFIGURED_FIELDS: &[(&str, &str)] = &[
    ("/interface/bridge/calea/print", "sniff-target"),
    ("/interface/bridge/calea/print", "sniff-target-port"),
    ("/interface/bonding/print", "slaves"),
    ("/interface/bridge/nat/print", "action"),
    ("/ip/firewall/calea/print", "sniff-target"),
    ("/ip/firewall/calea/print", "sniff-target-port"),
    ("/interface/bridge/msti/print", "identifier"),
    ("/interface/bridge/port/mst-override/print", "internal-path-cost"),
    ("/interface/l2tp-client/print", "use-ipsec"),
    ("/interface/mesh/print", "hwmp-default-hoplimit"),
    ("/interface/mesh/port/print", "path-cost"),
    ("/interface/ovpn-client/print", "auth"),
    ("/interface/pppoe-client/print", "user"),
    ("/interface/pptp-client/print", "allow"),
    ("/interface/sstp-client/print", "authentication"),
    ("/interface/pppoe-server/server/print", "service-name"),
    ("/interface/vrrp/print", "vrid"),
    ("/ip/dhcp-relay/print", "dhcp-server"),
    ("/ip/dhcp-server/alert/print", "interface"),
    ("/ip/hotspot/walled-garden/ip/print", "protocol"),
    ("/ip/dhcp-server/option/print", "code"),
    ("/ip/dhcp-server/option/sets/print", "options"),
    ("/ip/firewall/layer7-protocol/print", "regexp"),
    ("/ip/hotspot/ip-binding/print", "type"),
    ("/ip/hotspot/print", "HTTPS"),
    ("/ip/hotspot/walled-garden/print", "dst-host"),
    ("/ip/ipsec/identity/print", "auth-method"),
    ("/ip/proxy/access/print", "dst-address"),
    ("/ip/proxy/direct/print", "hits"),
    ("/ip/socks/access/print", "dst-address"),
    ("/ip/socks/users/print", "only-one"),
    ("/ip/tftp/print", "reading-window-size"),
    ("/ip/traffic-flow/target/print", "port"),
    ("/ip/upnp/interfaces/print", "interface"),
    ("/queue/tree/print", "rate"),
    ("/ppp/l2tp-secret/print", "address"),
    ("/radius/print", "authentication-port"),
    ("/tool/graphing/queue/print", "simple-queue"),
    ("/tool/graphing/resource/print", "store-on-disk"),
    ("/tool/traffic-monitor/print", "threshold"),
    ("/tool/netwatch/print", "interval"),
];

/// Fields returned by configured rows on `RouterOS` 6 guests.
const V6_CONFIGURED_FIELDS: &[(&str, &str)] = &[
    ("/routing/ospf/network/print", "network"),
    ("/routing/rip/network/print", "network"),
    ("/routing/bgp/network/print", "network"),
    ("/routing/bgp/aggregate/print", "prefix"),
    ("/routing/bgp/aggregate/print", "active"),
    ("/routing/rip/interface/print", "interface"),
    ("/routing/ospf/interface/print", "interface"),
    ("/routing/ospf/nbma-neighbor/print", "address"),
    ("/mpls/ldp/interface/print", "interface"),
    ("/mpls/ldp/accept-filter/print", "prefix"),
    ("/mpls/ldp/advertise-filter/print", "prefix"),
    ("/routing/rip/neighbor/print", "address"),
    ("/routing/ospf/area/range/print", "range"),
    ("/routing/mme/interface/print", "interface"),
    ("/routing/mme/network/print", "network"),
    ("/ip/dhcp-server/vendor-class-id/print", "vid"),
    ("/routing/bgp/instance/vrf/print", "routing-mark"),
    ("/interface/vpls/print", "vpls-id"),
    ("/ip/packing/print", "interface"),
    ("/routing/ospf/sham-link/print", "src-address"),
    ("/interface/dot1x/server/print", "interface"),
];

/// Fields returned by configured rows on `RouterOS` 7 guests.
const V7_CONFIGURED_FIELDS: &[(&str, &str)] = &[
    ("/routing/ospf/interface/print", "area"),
    ("/routing/ospf/lsa/print", "self-originated"),
    ("/routing/rip/interface/print", "instance"),
    ("/interface/dot1x/client/print", "identity"),
    ("/system/ntp/key/print", "key-id"),
    ("/routing/ospf/interface-template/print", "cost"),
    ("/interface/macsec/print", "profile"),
    ("/interface/wifi/security/multi-passphrase/print", "vlan-id"),
    ("/routing/gmp/print", "groups"),
    ("/routing/isis/interface/print", "l1.metric"),
    ("/routing/isis/lsp/print", "lsp-id"),
    ("/tool/traffic-generator/port/print", "first-header"),
    ("/tool/traffic-generator/packet-template/print", "assumed-ip-ttl"),
    ("/tool/traffic-generator/stream/print", "packet-size"),
    ("/tool/traffic-generator/raw-packet-template/print", "header-length"),
    ("/routing/isis/instance/print", "system-id"),
    ("/routing/isis/interface-template/print", "levels"),
    ("/routing/rip/keys/print", "key-id"),
    ("/interface/vxlan/vteps/print", "remote-ip"),
    ("/routing/pimsm/bsr/candidate/print", "priority"),
    ("/routing/pimsm/bsr/rp-candidate/print", "group"),
    ("/routing/ospf/static-neighbor/print", "address"),
    ("/interface/l2tp-ether/print", "circuit-id"),
    ("/routing/rip/static-neighbor/print", "address"),
    ("/routing/pimsm/static-rp/print", "group"),
    ("/routing/rpki/print", "port"),
    ("/routing/filter/select-rule/print", "do-take"),
    ("/interface/l2tp-ether/print", "connect-to"),
    ("/ip/socksify/print", "socks5-server"),
    ("/ipv6/nd/proxy/print", "address"),
    ("/mpls/mangle/print", "set-exp"),
    ("/mpls/traffic-eng/path/print", "use-cspf"),
    ("/interface/vpls/print", "peer"),
    ("/interface/vpls/print", "pw-l2mtu"),
    ("/interface/vpls/print", "pw-control-word"),
    ("/interface/vpls/print", "pw-type"),
    ("/ip/packing/print", "aggregated-size"),
    ("/interface/dot1x/server/print", "auth-types"),
    ("/interface/dot1x/server/print", "mac-auth-mode"),
    ("/interface/dot1x/server/print", "radius-mac-format"),
    ("/mpls/ldp/interface/print", "interface"),
    ("/mpls/ldp/accept-filter/print", "prefix"),
    ("/mpls/ldp/advertise-filter/print", "prefix"),
    ("/interface/6to4/print", "mtu"),
    ("/interface/gre6/print", "remote-address"),
    ("/interface/eoipv6/print", "tunnel-id"),
    ("/interface/ipipv6/print", "remote-address"),
    ("/ip/dns/adlist/print", "name-count"),
    ("/routing/filter/rule/print", "rule"),
    ("/routing/ospf/area/range/print", "prefix"),
    ("/interface/pppoe-client/print", "host-uniq"),
    ("/interface/macvlan/print", "mode"),
    ("/ip/dhcp-server/matcher/print", "code"),
    ("/ip/nat-pmp/interfaces/print", "type"),
    ("/routing/rule/print", "action"),
    ("/routing/ospf/instance/print", "version"),
    ("/routing/ospf/area/print", "area-id"),
    ("/mpls/interface/print", "mpls-mtu"),
    ("/mpls/ldp/print", "transport-addresses"),
    ("/ipv6/firewall/address-list/print", "list"),
    ("/ipv6/firewall/filter/print", "action"),
    ("/ipv6/pool/print", "prefix-length"),
    ("/ipv6/dhcp-client/print", "custom-duid"),
    ("/ipv6/dhcp-client/print", "custom-iana-id"),
    ("/ipv6/dhcp-client/print", "custom-iapd-id"),
    ("/ipv6/dhcp-client/print", "default-route-distance"),
    ("/ipv6/dhcp-client/print", "dhcp-options"),
    ("/ipv6/dhcp-client/print", "prefix-address-lists"),
    ("/ipv6/dhcp-client/print", "script"),
    ("/ipv6/dhcp-client/print", "rapid-commit"),
    ("/ipv6/dhcp-client/print", "use-interface-duid"),
    ("/routing/pimsm/instance/print", "afi"),
    ("/routing/pimsm/interface-template/print", "interfaces"),
    ("/routing/filter/community-list/print", "communities"),
    ("/routing/filter/community-large-list/print", "communities"),
    ("/routing/filter/community-ext-list/print", "communities"),
    ("/routing/bfd/configuration/print", "min-rx"),
    ("/routing/rip/instance/print", "afi"),
    ("/routing/rip/interface-template/print", "interfaces"),
    ("/routing/igmp-proxy/interface/print", "upstream"),
    ("/interface/wifi/channel/print", "band"),
    ("/interface/wifi/datapath/print", "bridge"),
    ("/interface/wifi/configuration/print", "channel.frequency"),
    ("/interface/wifi/aaa/print", "interim-update"),
    ("/interface/wifi/steering/print", "rrm"),
    ("/interface/wifi/interworking/print", "name"),
    ("/interface/wifi/security/print", "authentication-types"),
    ("/interface/wifi/access-list/print", "mac-address"),
    ("/interface/wifi/provisioning/print", "master-configuration"),
];

#[test]
fn configured_chr_rows_have_typed_field_evidence_on_every_supported_release() {
    let baseline = serde_json::from_str::<SchemaFieldBaseline>(include_str!("../fixtures/routeros-fields.json"))
        .expect("field baseline should parse");
    for version in ROUTEROS_VERSIONS {
        let version = version.as_str();
        let mut cases = SHARED_CONFIGURED_FIELDS.to_vec();
        if version.starts_with("6.") {
            cases.extend_from_slice(V6_CONFIGURED_FIELDS);
        } else {
            cases.extend_from_slice(V7_CONFIGURED_FIELDS);
            if !matches!(version, "7.20.7" | "7.20.8" | "7.21.4" | "7.21.5") {
                cases.push(("/ip/reverse-proxy/print", "ip-address"));
            }
            if matches!(
                version,
                "7.20.7" | "7.20.8" | "7.21.4" | "7.22.1" | "7.22.2" | "7.22.3" | "7.23"
            ) {
                cases.push(("/routing/route/rule/print", "action"));
            }
            if !matches!(version, "7.20.7" | "7.20.8" | "7.21.4" | "7.21.5") {
                cases.push(("/interface/wifi/network/print", "ssid"));
            }
        }
        for (command, field) in cases {
            let observation = baseline
                .observations
                .iter()
                .find(|entry| entry.router_os_version == version && entry.command == command)
                .unwrap_or_else(|| panic!("RouterOS {version} lacks typed {command} evidence"));
            assert!(
                observation.fields.contains(".id") && observation.fields.contains(field),
                "RouterOS {version} lacks {field} on {command}"
            );
        }
    }
}

#[derive(Deserialize)]
struct PopulatedEndpoint {
    command: String,
    fields: Vec<String>,
    versions: Vec<String>,
}

#[test]
fn every_observed_populated_chr_endpoint_has_a_print_command() {
    let fixture = serde_json::from_str::<PopulatedEndpointFixture>(include_str!("../fixtures/chr-populated-rows.json"))
        .expect("populated CHR endpoint inventory should parse");
    assert_eq!(fixture.format, 1);
    let known = PrintCommand::all()
        .into_iter()
        .map(|command| command.as_path().to_owned())
        .collect::<BTreeSet<_>>();
    let versions = ROUTEROS_VERSIONS
        .iter()
        .map(|version| version.as_str())
        .collect::<BTreeSet<_>>();
    let baseline = serde_json::from_str::<SchemaFieldBaseline>(include_str!("../fixtures/routeros-fields.json"))
        .expect("field baseline should parse");
    let mut observed = BTreeMap::<(&str, &str), BTreeSet<&str>>::new();
    for observation in &baseline.observations {
        observed
            .entry((&observation.router_os_version, &observation.command))
            .or_default()
            .extend(observation.fields.iter().map(String::as_str));
    }
    let mut seen = BTreeSet::new();
    for endpoint in fixture.endpoints {
        assert!(seen.insert(endpoint.command.clone()), "duplicate {}", endpoint.command);
        assert!(known.contains(&endpoint.command), "unmodeled {}", endpoint.command);
        assert!(endpoint.fields.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(
            endpoint
                .versions
                .iter()
                .all(|version| versions.contains(version.as_str()))
        );
        let mut field_evidence = BTreeSet::new();
        for version in &endpoint.versions {
            let fields = observed
                .get(&(version.as_str(), endpoint.command.as_str()))
                .unwrap_or_else(|| panic!("missing baseline row for RouterOS {version} {}", endpoint.command));
            field_evidence.extend(fields.iter().copied());
        }
        assert!(
            endpoint
                .fields
                .iter()
                .all(|field| field_evidence.contains(field.as_str())),
            "missing field evidence for {}",
            endpoint.command
        );
    }
    assert_eq!(seen.len(), 200);
}

/// Exercise successful MAC and ARP replies, rather than timeout-only samples.
#[tokio::test]
#[ignore = "Boots two local CHRs per catalog release; run explicitly"]
async fn every_catalog_version_has_successful_typed_mac_and_arp_pings() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = *version;
        }
        let report = audit_diagnostic_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        let commands = &report.inventories[0].commands;
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].command, "/ping");
        assert_eq!(commands[0].assertions, 8);
        assert!(matches!(commands[0].exercise, CommandExercise::Read { rows: 6 }));
    }
}

/// Require live BGP route exchange and observable refresh/resend/recovery effects.
#[tokio::test]
#[ignore = "Boots two local CHRs per catalog release; run explicitly"]
async fn every_catalog_version_has_typed_bgp_sessions_and_runtime_controls() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = *version;
        }
        let report = audit_bgp_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        assert_eq!(report.inventories.len(), 2);
        let commands = &report.inventories[0].commands;
        let menu = if version.as_str().starts_with('6') {
            "/routing/bgp/peer"
        } else {
            "/routing/bgp/session"
        };
        let actions = if version.as_str().starts_with('6') {
            &["refresh", "resend", "refresh-all", "resend-all"][..]
        } else {
            &["refresh", "resend"][..]
        };
        for action in actions {
            assert!(
                commands
                    .iter()
                    .any(|entry| entry.command == format!("{menu}/{action}") && entry.assertions > 0)
            );
        }
        for inventory in &report.inventories {
            assert!(
                inventory
                    .commands
                    .iter()
                    .any(|entry| entry.command.ends_with("/route/print") && entry.assertions == 2)
            );
            assert!(
                inventory
                    .commands
                    .iter()
                    .any(|entry| entry.command == "/routing/bgp/advertisements/print" && entry.assertions == 3)
            );
        }
        if version.as_str().starts_with('6') {
            for inventory in &report.inventories {
                let getter = inventory
                    .commands
                    .iter()
                    .find(|entry| entry.command == "/routing/bgp/advertisements/get")
                    .unwrap();
                match &getter.exercise {
                    CommandExercise::Read { .. } => assert_eq!(getter.verified_properties.len(), 4),
                    CommandExercise::Failed(_) => assert!(!getter.property_failures.is_empty()),
                    other => panic!("advertisement getter has no probe outcome: {other:?}"),
                }
            }
        }
        if version.as_str().starts_with('7') {
            assert!(commands.iter().any(
                |entry| entry.command == "/routing/bgp/session/dump-saved-advertisements" && entry.assertions == 2
            ));
            assert!(
                commands
                    .iter()
                    .any(|entry| entry.command == "/routing/bgp/session/stop" && entry.assertions > 0)
            );
            assert!(
                commands
                    .iter()
                    .any(|entry| entry.command == "/routing/bgp/session/clear" && entry.assertions == 2)
            );
        }
    }
}

/// Require authenticated sessions and nonempty typed runtime replies on every release.
#[tokio::test]
#[ignore = "Boots two owned local CHRs per catalog release; run explicitly"]
async fn every_catalog_version_has_active_typed_pppoe_sessions() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = *version;
        }
        let report = audit_pppoe_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for command in [
            "/interface/pppoe-client/print",
            "/interface/pppoe-client/monitor",
            "/interface/pppoe-server/print",
            "/ppp/active/print",
        ] {
            assert!(
                report
                    .inventories
                    .iter()
                    .flat_map(|inventory| &inventory.commands)
                    .any(|entry| entry.command == command
                        && matches!(entry.exercise, CommandExercise::Read { rows } if rows > 0)
                        && entry.assertions > 0),
                "{}: missing populated typed proof for {command}",
                version.as_str()
            );
        }
        for command in [
            "/interface/pppoe-client/get",
            "/interface/pppoe-server/get",
            "/ppp/active/get",
        ] {
            assert!(
                report
                    .inventories
                    .iter()
                    .flat_map(|inventory| &inventory.commands)
                    .any(|entry| entry.command == command && entry.assertions > 0),
                "{}: missing checked getters for {command}",
                version.as_str()
            );
        }
        for command in [
            "/ppp/active/remove",
            "/interface/pppoe-client/disable",
            "/interface/pppoe-client/enable",
        ] {
            assert!(
                report
                    .inventories
                    .iter()
                    .flat_map(|inventory| &inventory.commands)
                    .any(|entry| entry.command == command
                        && matches!(entry.exercise, CommandExercise::ProbedMutation { assertions } if assertions > 0)),
                "{}: missing observed state transition for {command}",
                version.as_str()
            );
        }
    }
}

/// Require real DHCP bindings and observable controls across the owned link.
#[tokio::test]
#[ignore = "Boots two local CHRs per catalog release; run explicitly"]
async fn every_catalog_version_has_active_typed_dhcp_bindings_and_controls() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = *version;
        }
        let report = audit_dhcp_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        let client = report
            .inventories
            .iter()
            .find(|inventory| inventory.router == "peer-client")
            .unwrap();
        let server = report
            .inventories
            .iter()
            .find(|inventory| inventory.router == "peer-server")
            .unwrap();
        for command in ["/ip/dhcp-client/renew", "/ip/dhcp-client/release"] {
            assert!(
                client
                    .commands
                    .iter()
                    .any(|entry| entry.command == command && entry.assertions == 2)
            );
        }
        assert!(
            server
                .commands
                .iter()
                .any(|entry| entry.command == "/ip/dhcp-server/lease/make-static" && entry.assertions == 2)
        );
        assert!(
            client
                .commands
                .iter()
                .any(|entry| entry.command == "/ip/dhcp-client/print" && entry.assertions >= 5)
        );
        assert!(
            server
                .commands
                .iter()
                .any(|entry| entry.command == "/ip/dhcp-server/lease/print" && entry.assertions >= 4)
        );
        assert!(
            server
                .commands
                .iter()
                .any(|entry| entry.command == "/ip/dhcp-server/lease/set" && entry.assertions == 9)
        );
        let reconfigure = server
            .commands
            .iter()
            .find(|entry| entry.command == "/ip/dhcp-server/lease/send-reconfigure")
            .unwrap();
        assert!(matches!(
            reconfigure.exercise,
            CommandExercise::ProbedMutation { assertions: 10 } | CommandExercise::Unavailable(_)
        ));
    }
}

/// Require active delegated prefixes with installed IPv6 support on every owned release.
#[tokio::test]
#[ignore = "Boots and enables IPv6 on owned local CHRs; run explicitly"]
async fn every_catalog_version_has_active_typed_dhcpv6_delegation_and_controls() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = *version;
        }
        let report = audit_dhcpv6_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        let client = report
            .inventories
            .iter()
            .find(|inventory| inventory.router == "peer-client")
            .unwrap();
        let server = report
            .inventories
            .iter()
            .find(|inventory| inventory.router == "peer-server")
            .unwrap();
        for (command, assertions) in [("/ipv6/dhcp-client/renew", 2), ("/ipv6/dhcp-client/release", 3)] {
            assert!(client.commands.iter().any(|entry| entry.command == command && matches!(entry.exercise, CommandExercise::ProbedMutation { assertions: count } if count == assertions)));
        }
        assert!(
            server
                .commands
                .iter()
                .any(|entry| entry.command == "/ipv6/dhcp-server/binding/make-static"
                    && matches!(entry.exercise, CommandExercise::ProbedMutation { assertions: 2 }))
        );
        for (inventory, command) in [
            (client, "/ipv6/pool/print"),
            (server, "/ipv6/route/print"),
            (server, "/ipv6/dhcp-server/binding/print"),
        ] {
            assert!(inventory.commands.iter().any(|entry| entry.command == command
                && entry.assertions > 0
                && matches!(entry.exercise, CommandExercise::Read { rows } if rows > 0)));
        }
        for inventory in [client, server] {
            for (command, assertions) in [
                ("/tool/sniffer/set", 5),
                ("/tool/sniffer/start", 1),
                ("/tool/sniffer/stop", 1),
            ] {
                assert!(inventory.commands.iter().any(|entry| entry.command == command
                    && matches!(entry.exercise, CommandExercise::ProbedMutation { assertions: count } if count == assertions)));
            }
            for command in ["/tool/sniffer/packet/print", "/tool/sniffer/protocol/print"] {
                assert!(inventory.commands.iter().any(|entry| entry.command == command
                    && entry.assertions > 0
                    && matches!(entry.exercise, CommandExercise::Read { rows } if rows > 0)));
            }
        }
        if version.as_str().starts_with('6') {
            for inventory in [client, server] {
                for command in ["/system/package/enable", "/system/package/unschedule"] {
                    assert!(inventory.commands.iter().any(|entry| entry.command == command
                        && matches!(entry.exercise, CommandExercise::ProbedMutation { assertions: 2 })));
                }
            }
        }
    }
}

/// Populated capture views and lifecycle effects on every catalog version.
#[tokio::test]
#[ignore = "Boots owned CHR peers for every catalog release; run explicitly"]
async fn every_catalog_version_has_populated_sniffer_views_and_owned_capture_lifecycle() {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
    )
    .unwrap();
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        for guest in &mut config.devices {
            guest.version = *version;
        }
        let report = audit_sniffer_peer_schema(&config).await.unwrap();
        assert!(report.is_clean(), "{}: {}", version.as_str(), report.format_problems());
        for inventory in &report.inventories {
            if inventory.router == "peer-server" {
                assert!(
                    inventory
                        .commands
                        .iter()
                        .any(|entry| entry.command == "/tool/sniffer/quick"
                            && matches!(entry.exercise, CommandExercise::ProbedMutation { assertions: 4 }))
                );
            }
            for command in [
                "/tool/sniffer/packet/print",
                "/tool/sniffer/host/print",
                "/tool/sniffer/connection/print",
                "/tool/sniffer/protocol/print",
            ] {
                assert!(inventory.commands.iter().any(|entry| entry.command == command
                    && entry.assertions > 0
                    && matches!(entry.exercise,CommandExercise::Read{rows} if rows>0)));
            }
            for (command, assertions) in [
                ("/tool/sniffer/set", 5),
                ("/tool/sniffer/start", 1),
                ("/tool/sniffer/stop", 1),
                ("/tool/sniffer/save", 2),
                ("/file/remove", 1),
            ] {
                assert!(inventory.commands.iter().any(|entry|entry.command==command && matches!(entry.exercise,CommandExercise::ProbedMutation{assertions:count} if count==assertions)));
            }
            assert!(
                inventory
                    .commands
                    .iter()
                    .any(|entry| entry.command == "/tool/sniffer/reset"
                        && matches!(
                            entry.exercise,
                            CommandExercise::ProbedMutation { assertions: 4 } | CommandExercise::Unavailable(_)
                        ))
            );
        }
    }
}

mod baseline;
mod catalog;
mod clearing;
mod probes;
