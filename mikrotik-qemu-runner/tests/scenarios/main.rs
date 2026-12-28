// SPDX-License-Identifier: MIT OR Apache-2.0

//! Live scenario tests for bundled QEMU runner scenario files.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Once;
use std::time::Duration;

use mikrotik_client::Error as ClientError;
use mikrotik_client::commands::PrintCommand;
use mikrotik_client::commands::interface::Interface;
use mikrotik_client::commands::ip::Ip;
use mikrotik_client::commands::routing::Routing;
use mikrotik_client::commands::system::System;
use mikrotik_common::info_with_label;
use mikrotik_common::logging::init_tracing;
use mikrotik_qemu_runner::OwnedDiskBus;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use mikrotik_qemu_runner::Result;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_qemu_runner::TrafficGenerationActivation;
use mikrotik_qemu_runner::audit::audit_binary_files;
use mikrotik_qemu_runner::audit::audit_binary_script_environment;
use mikrotik_qemu_runner::audit::audit_history_replay;
use mikrotik_qemu_runner::audit::audit_interface_notifications;
use mikrotik_qemu_runner::audit::audit_interface_queues;
use mikrotik_qemu_runner::audit::audit_isolated_socks_faults;
use mikrotik_qemu_runner::audit::audit_local_import;
use mikrotik_qemu_runner::audit::audit_local_logging;
use mikrotik_qemu_runner::audit::audit_local_resolution;
use mikrotik_qemu_runner::audit::audit_local_settings;
use mikrotik_qemu_runner::audit::audit_log_buffers;
use mikrotik_qemu_runner::audit::audit_loopback_ping;
use mikrotik_qemu_runner::audit::audit_ppp_server_monitors;
use mikrotik_qemu_runner::audit::audit_proxy_runtime;
use mikrotik_qemu_runner::audit::audit_root_traps;
use mikrotik_qemu_runner::audit::audit_script_jobs;
use mikrotik_qemu_runner::audit::audit_script_traps;
use mikrotik_qemu_runner::audit::audit_virtual_mac_noops;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::ip::ArpEntry;
use mikrotik_types::api::ip::Ipv6Neighbor;
use mikrotik_types::api::routing::BgpSession;
use mikrotik_types::api::system::Identity;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::sleep;
use tokio::time::timeout;
use tracing::Level;

/// Initialize test logging once per test binary.
static INIT_TRACING: Once = Once::new();

#[test]
fn every_catalog_version_checks_both_ntp_servers_and_wins_network_options() {
    let scenario =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml")).unwrap();
    for guest in &scenario.devices {
        assert!(
            guest
                .bootstrap
                .iter()
                .any(|step| step.command == "/ip/dhcp-server/network/print"
                    && step.expectation.as_ref().is_some_and(|expect| expect
                        .select
                        .get("address")
                        .is_some_and(|address| address == "198.18.0.0/24")
                        && expect
                            .values
                            .get("ntp-server")
                            .is_some_and(|value| value == "192.0.2.1,192.0.2.2")
                        && expect
                            .values
                            .get("wins-server")
                            .is_some_and(|value| value == "192.0.2.3")))
        );
    }
}

/// Bundled scenario manifest file names.
const SCENARIOS: &[&str] = &[
    "change-events.toml",
    "throughput-peers.toml",
    "one-router.toml",
    "two-router.toml",
    "three-router-with-bgp.toml",
    "isp-network.toml",
    "config-stress.toml",
    "version-stress-test.toml",
];

/// Spawn one bundled scenario and let `Drop` clean it up.
async fn spawn_scenario(file_name: &str) -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());

    let scenario_conf = ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios").join(file_name))?;
    info_with_label!(
        scenario_conf.name,
        "Starting scenario with {} device(s) and {} link(s)",
        scenario_conf.devices.len(),
        scenario_conf.links.len()
    );

    let scenario = Scenario::spawn(&scenario_conf).await?;
    assert_eq!(scenario.name(), scenario_conf.name);
    assert_eq!(scenario.devices().len(), scenario_conf.devices.len());
    Ok(())
}

#[test]
fn version_stress_manifest_covers_catalog_exactly() {
    let scenario = ScenarioConfig::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("scenarios")
            .join("version-stress-test.toml"),
    )
    .expect("version stress scenario should parse");
    let manifest_versions = scenario
        .devices
        .iter()
        .map(|device| device.version)
        .collect::<BTreeSet<_>>();
    let catalog_versions = ROUTEROS_VERSIONS.iter().copied().collect::<BTreeSet<_>>();

    assert_eq!(
        scenario.devices.len(),
        manifest_versions.len(),
        "scenario versions must be unique"
    );
    assert_eq!(manifest_versions, catalog_versions);
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "Boots supported QKD CHRs sequentially and exercises an owned local TLS KME"]
async fn qkd_tls_catalog_scenario() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let config = ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/qkd-tls.toml"))?;
    for device in &config.devices {
        let guest = mikrotik_qemu_runner::MikrotikD::spawn(device).await?;
        let audit = Box::pin(mikrotik_qemu_runner::audit::audit_qkd_tls(&guest)).await?;
        assert_eq!(audit.fields.len(), 5);
    }
    Ok(())
}

fn assert_version_specific_families(version: &str, commands: &BTreeSet<&str>) {
    if version.starts_with("7.") {
        for required in [
            "/interface/wireguard/peers/add",
            "/ipv6/address/add",
            "/ipv6/dhcp-client/add",
            "/ipv6/dhcp-server/add",
            "/ipv6/dhcp-server/binding/add",
            "/ipv6/dhcp-relay/add",
            "/ipv6/neighbor/add",
            "/ipv6/nd/add",
            "/ipv6/route/add",
            "/ip/vrf/add",
            "/routing/table/add",
            "/routing/bgp/template/add",
            "/routing/bgp/connection/add",
        ] {
            assert!(commands.contains(required), "{} lacks {required}", version);
        }
        assert!(!commands.contains("/routing/bgp/peer/add"));
    } else {
        assert!(commands.contains("/routing/bgp/peer/add"));
        for required in [
            "/caps-man/access-list/add",
            "/caps-man/channel/add",
            "/caps-man/configuration/add",
            "/caps-man/datapath/add",
            "/caps-man/provisioning/add",
            "/caps-man/rates/add",
            "/caps-man/security/add",
            "/ip/route/rule/add",
            "/ip/route/vrf/add",
            "/routing/filter/add",
            "/routing/prefix-lists/add",
        ] {
            assert!(commands.contains(required), "{} lacks {required}", version);
        }
        assert!(!commands.contains("/routing/bgp/connection/add"));
        assert!(!commands.contains("/interface/wireguard/add"));
        assert!(!commands.contains("/ipv6/address/add"));
        assert!(!commands.contains("/ipv6/dhcp-client/add"));
        assert!(!commands.contains("/ipv6/dhcp-server/add"));
        assert!(!commands.contains("/ipv6/dhcp-server/binding/add"));
        assert!(!commands.contains("/ipv6/dhcp-relay/add"));
    }
}

#[tokio::test]
#[ignore = "Boots CHR in QEMU"]
async fn one_router_scenario() -> Result<()> {
    spawn_scenario("one-router.toml").await
}

#[tokio::test]
#[ignore = "Boots multiple CHRs in QEMU"]
async fn two_router_scenario() -> Result<()> {
    spawn_scenario("two-router.toml").await
}

/// Traffic must create dynamic rows that the typed API can actually decode.
#[tokio::test]
#[ignore = "Boots linked CHRs and sends IPv4/IPv6 traffic"]
async fn linked_router_traffic_decodes_dynamic_rows() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let config = ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/two-router.toml"))?;
    let scenario = Scenario::spawn(&config).await?;
    let router = scenario.device("R01").expect("scenario has R01");
    let client = router.client().await?;

    for address in ["192.0.2.2", "2001:db8:12::2"] {
        let replies = client
            .call("/ping", &[("address", Some(address)), ("count", Some("3"))])
            .await?;
        assert!(
            replies.iter().any(|row| row.contains_key("time")),
            "/ping to {address} returned no successful echo replies"
        );
    }

    timeout(Duration::from_secs(15), async {
        loop {
            let rows: Vec<ArpEntry> = client.print(PrintCommand::Ip(Ip::ArpEntry)).await?;
            if rows.iter().any(|row| {
                row.address.is_some_and(|address| address.to_string() == "192.0.2.2") && row.dynamic == Some(true)
            }) {
                break Result::Ok(());
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("IPv4 ping did not create a dynamic ARP row")?;

    timeout(Duration::from_secs(15), async {
        loop {
            let rows: Vec<Ipv6Neighbor> = client.print(PrintCommand::Ip(Ip::Ipv6Neighbor)).await?;
            if rows.iter().any(|row| {
                row.address
                    .as_ref()
                    .is_some_and(|address| address.to_string() == "2001:db8:12::2")
            }) {
                break Result::Ok(());
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("IPv6 ping did not create a neighbor row")?;
    Ok(())
}

/// Configured BGP peers count as coverage only after a live session appears.
#[tokio::test]
#[ignore = "Boots three linked CHRs and waits for BGP"]
async fn linked_router_bgp_decodes_established_sessions() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let config =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/three-router-with-bgp.toml"))?;
    let scenario = Scenario::spawn(&config).await?;
    for name in ["R01", "R02", "R03"] {
        let client = scenario
            .device(name)
            .expect("scenario has named router")
            .client()
            .await?;
        timeout(Duration::from_secs(90), async {
            loop {
                let sessions: Vec<BgpSession> = client.print(PrintCommand::Routing(Routing::BgpSession)).await?;
                if sessions.iter().any(|session| session.established == Some(true)) {
                    break Result::Ok(());
                }
                sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .expect("BGP session was not established")?;
    }
    Ok(())
}

/// Exercise exact binary API values and rejection without committing a broken row.
#[tokio::test]
#[ignore = "Boots a CHR and checks value roundtrips"]
async fn api_value_roundtrips_and_invalid_field_rejection() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let config = ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/one-router.toml"))?;
    let scenario = Scenario::spawn(&config).await?;
    let client = scenario.device("R01").expect("scenario has R01").client().await?;
    client
        .call(
            "/interface/bridge/add",
            &[("name", Some("api-value-fixture")), ("protocol-mode", Some("none"))],
        )
        .await?;
    let rows: Vec<Bridge> = client.print(PrintCommand::Interface(Interface::Bridge)).await?;
    let id = rows
        .iter()
        .find(|row| {
            row.name
                .as_ref()
                .is_some_and(|name| name.to_string() == "api-value-fixture")
        })
        .and_then(|row| row.id.as_ref())
        .expect("new bridge has a row ID")
        .to_string();
    for value in ["with spaces", "comma,value", "equals=value", "unicode é λ"] {
        client
            .call(
                "/interface/bridge/set",
                &[("numbers", Some(&id)), ("comment", Some(value))],
            )
            .await?;
        let rows: Vec<Bridge> = client.print(PrintCommand::Interface(Interface::Bridge)).await?;
        let bridge = rows
            .iter()
            .find(|row| row.id.as_ref().is_some_and(|actual| actual.to_string() == id));
        assert_eq!(bridge.and_then(|row| row.comment.as_deref()), Some(value));
    }
    assert!(
        client
            .call(
                "/interface/bridge/set",
                &[("numbers", Some(&id)), ("protocol-mode", Some("invalid-mode"))]
            )
            .await
            .is_err(),
        "RouterOS accepted an invalid bridge protocol mode"
    );
    let rows: Vec<Bridge> = client.print(PrintCommand::Interface(Interface::Bridge)).await?;
    let bridge = rows
        .iter()
        .find(|row| row.id.as_ref().is_some_and(|actual| actual.to_string() == id));
    assert_eq!(bridge.and_then(|row| row.comment.as_deref()), Some("unicode é λ"));
    client
        .call("/interface/bridge/remove", &[("numbers", Some(&id))])
        .await?;
    let rows: Vec<Bridge> = client.print(PrintCommand::Interface(Interface::Bridge)).await?;
    assert!(
        !rows
            .iter()
            .any(|row| row.id.as_ref().is_some_and(|actual| actual.to_string() == id))
    );
    Ok(())
}

/// A live listener must report a mutation and leave its API session usable.
#[tokio::test]
#[ignore = "Boots a CHR and samples a live API listener"]
async fn api_listener_is_bounded_and_cancelled() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let config = ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/one-router.toml"))?;
    let scenario = Scenario::spawn(&config).await?;
    let router = scenario.device("R01").expect("scenario has R01");
    let listener = router.client().await?;
    let writer = router.client().await?;
    let watching = tokio::spawn(async move {
        let rows = listener
            .sample_stream(
                "/interface/listen",
                &[],
                Duration::from_secs(10),
                NonZeroUsize::new(8).expect("positive row limit"),
            )
            .await?;
        let identity = listener.call("/system/identity/print", &[]).await?;
        Result::Ok((rows, identity))
    });
    sleep(Duration::from_millis(250)).await;
    writer
        .call("/interface/bridge/add", &[("name", Some("api-listen-fixture"))])
        .await?;
    let (events, identity) = watching.await.expect("listener task completed")?;
    assert!(
        events
            .iter()
            .any(|row| row.get("name").is_some_and(|name| name == "api-listen-fixture"))
    );
    assert_eq!(identity.len(), 1);
    Ok(())
}

/// Reboot a disposable guest and require API loss followed by typed recovery.
#[tokio::test]
#[ignore = "Reboots a disposable CHR guest"]
async fn api_reboot_recovers_configured_identity() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let config = ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/one-router.toml"))?;
    let scenario = Scenario::spawn(&config).await?;
    let router = scenario.device("R01").expect("scenario has R01");
    let client = router.client().await?;
    let before: Vec<Identity> = client.print(PrintCommand::System(System::Identity)).await?;
    assert_eq!(before.first().and_then(|row| row.name.as_deref()), Some("R01"));

    if let Err(error) = client.call("/system/reboot", &[]).await {
        assert!(
            matches!(
                error,
                ClientError::ConnectionClosed { .. } | ClientError::Transport { .. } | ClientError::Fatal { .. }
            ),
            "/system/reboot failed before disconnect: {error}"
        );
    }
    timeout(Duration::from_secs(90), async {
        loop {
            if client.call("/system/identity/print", &[]).await.is_err() {
                break;
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("API connection did not close during reboot");

    let recovered = timeout(Duration::from_secs(150), router.client())
        .await
        .expect("RouterOS API did not recover after reboot")?;
    let after: Vec<Identity> = recovered.print(PrintCommand::System(System::Identity)).await?;
    assert_eq!(after.first().and_then(|row| row.name.as_deref()), Some("R01"));
    Ok(())
}

/// Compare binary API and `RouterOS` REST for the same configured guest state.
#[tokio::test]
#[ignore = "Boots a CHR and compares binary API and REST responses"]
async fn api_and_rest_agree_on_configured_rows() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let config = ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/one-router.toml"))?;
    let scenario = Scenario::spawn(&config).await?;
    let router = scenario.device("R01").expect("scenario has R01");
    let client = router.client().await?;
    client.call("/ip/service/enable", &[("numbers", Some("www"))]).await?;
    client
        .call(
            "/interface/bridge/add",
            &[
                ("name", Some("rest-diff-fixture")),
                ("protocol-mode", Some("none")),
                ("comment", Some("a=b, c")),
            ],
        )
        .await?;

    let identity: Vec<Identity> = client.print(PrintCommand::System(System::Identity)).await?;
    let rest_identity = rest_get(router.http_socket(), "/rest/system/identity").await;
    assert_eq!(
        identity.first().and_then(|row| row.name.as_deref()),
        rest_identity["name"].as_str()
    );

    let bridges: Vec<Bridge> = client.print(PrintCommand::Interface(Interface::Bridge)).await?;
    let bridge = bridges
        .iter()
        .find(|row| {
            row.name
                .as_ref()
                .is_some_and(|name| name.to_string() == "rest-diff-fixture")
        })
        .expect("binary API returned the fixture bridge");
    let rest_bridges = rest_get(router.http_socket(), "/rest/interface/bridge").await;
    let rest_bridge = rest_bridges
        .as_array()
        .expect("REST bridge response is an array")
        .iter()
        .find(|row| row["name"] == "rest-diff-fixture")
        .expect("REST returned the fixture bridge");
    assert_eq!(bridge.comment.as_deref(), rest_bridge["comment"].as_str());
    assert_eq!(bridge.protocol_mode.as_deref(), rest_bridge["protocol-mode"].as_str());
    Ok(())
}

/// Read one localhost-only REST endpoint with the disposable guest's default login.
async fn rest_get(socket: SocketAddr, path: &str) -> serde_json::Value {
    let mut stream = TcpStream::connect(socket).await.expect("REST host port is forwarded");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic YWRtaW46\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.expect("send REST request");
    let mut response = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
        .await
        .expect("REST response deadline")
        .expect("read REST response");
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP response has headers");
    let header = std::str::from_utf8(&response[..header_end]).expect("HTTP headers are UTF-8");
    let status = header.lines().next().expect("HTTP status line");
    assert!(
        status.starts_with("HTTP/1.1 200") || status.starts_with("HTTP/1.0 200"),
        "REST GET {path}: {status}"
    );
    serde_json::from_slice(&response[header_end + 4..]).expect("REST body is JSON")
}

#[tokio::test]
#[ignore = "Boots multiple CHRs in QEMU"]
async fn three_router_bgp_scenario() -> Result<()> {
    spawn_scenario("three-router-with-bgp.toml").await
}

#[tokio::test]
#[ignore = "Boots multiple CHRs in QEMU"]
async fn isp_network_scenario() -> Result<()> {
    spawn_scenario("isp-network.toml").await
}

#[tokio::test]
#[ignore = "Boots many CHRs in QEMU"]
async fn config_stress_scenario() -> Result<()> {
    spawn_scenario("config-stress.toml").await
}

#[tokio::test]
#[ignore = "Boots every cataloged RouterOS version in QEMU"]
async fn version_stress_test_scenario() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let config =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/version-stress-test.toml"))?;
    let scenario = Box::pin(Scenario::spawn(&config)).await?;
    for guest in scenario.devices() {
        Box::pin(audit_binary_files(guest)).await?;
        Box::pin(audit_binary_script_environment(guest)).await?;
        Box::pin(audit_root_traps(guest)).await?;
        Box::pin(audit_script_jobs(guest)).await?;
        Box::pin(audit_script_traps(guest)).await?;
        Box::pin(audit_virtual_mac_noops(guest)).await?;
        Box::pin(audit_interface_queues(guest)).await?;
        Box::pin(audit_ppp_server_monitors(guest)).await?;
        Box::pin(audit_local_resolution(guest)).await?;
        Box::pin(audit_local_import(guest)).await?;
        #[cfg(unix)]
        if config.devices.iter().any(|device| {
            device.name == guest.name()
                && device
                    .bootstrap
                    .iter()
                    .any(|command| command.command == "/ip/ipsec/key/qkd/set")
        }) {
            Box::pin(mikrotik_qemu_runner::audit::audit_qkd_tls(guest)).await?;
        }
        Box::pin(audit_local_logging(guest)).await?;
        Box::pin(audit_local_settings(guest)).await?;
        Box::pin(audit_log_buffers(guest)).await?;
        Box::pin(audit_proxy_runtime(guest)).await?;
        Box::pin(audit_loopback_ping(guest)).await?;
        Box::pin(audit_history_replay(guest)).await?;
        let audit = Box::pin(audit_interface_notifications(guest)).await?;
        assert!(audit.rows() >= 3);
        assert_eq!(audit.responses().len(), 2);
    }
    Ok(())
}

/// Native faults require restart cleanup on fresh guests, separate from the populated stress matrix.
#[tokio::test]
#[ignore = "Boots and power cycles every cataloged RouterOS version in QEMU"]
async fn version_stress_socks_native_faults() -> Result<()> {
    INIT_TRACING.call_once(|| init_tracing(Level::INFO).unwrap());
    let template =
        ScenarioConfig::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scenarios/socks-native-faults.toml"))?;
    for version in ROUTEROS_VERSIONS {
        let mut config = template.clone();
        config.devices[0].version = *version;
        let name = config.devices[0].name.clone();
        let mut scenario = Box::pin(Scenario::spawn(&config)).await?;
        let guest = scenario.device_mut(&name).expect("fresh owned SOCKS guest");
        Box::pin(audit_isolated_socks_faults(guest)).await?;
    }
    Ok(())
}

mod bridging;
mod catalog;
mod diagnostics;
mod families;
mod network;
mod profiles;
mod storage;
