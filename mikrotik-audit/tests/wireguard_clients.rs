// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate private client configuration in memory on disposable, isolated CHRs.

use core::time::Duration;
use std::path::PathBuf;
use std::thread;

use mikrotik_client::Client;
use mikrotik_client::Error;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::ROUTEROS_VERSIONS;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use tokio::runtime::Builder;
use tokio::time::timeout;

const PEERS: &str = "/interface/wireguard/peers/print";
const INTERFACES: &str = "/interface/wireguard/print";
const SHOW: &str = "/interface/wireguard/peers/show-client-config";

/// Compare exactly one occurrence without exposing the private payload in a failed assertion.
fn matches_field(config: &str, name: &str, expected: &str) -> bool {
    let mut values = config
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.trim());
    values.next() == Some(expected) && values.next().is_none()
}

#[test]
fn config_fields_reject_duplicates_and_preserve_padding() {
    assert!(matches_field("PrivateKey = fake=\r\n", "PrivateKey", "fake="));
    assert!(!matches_field("PrivateKey = fake=", "PrivateKey", "fake"));
    assert!(!matches_field("Address=a\nAddress=b", "Address", "a"));
    assert!(!matches_field("OtherAddress=a", "Address", "a"));
}

async fn check_client(client: &Client, version: &str, peer: &Row, interface: &Row) -> Result<(), Error> {
    let mut args = vec![("number", Some(peer[".id"].as_str())), ("as-value", Some(""))];
    if !version.starts_with("7.20.") {
        args.push(("show-sensitive", Some("")));
    }
    let reply = client.call_with_completion(SHOW, &args).await?;
    assert!(reply.completion.is_empty() && reply.rows.len() == 1);
    let config = &reply.rows[0]["conf"];
    assert!(config.contains("[Interface]") && config.contains("[Peer]"));
    assert!(!peer["private-key"].is_empty() && !interface["public-key"].is_empty());
    for (field, value) in [
        ("PrivateKey", peer["private-key"].as_str()),
        ("PublicKey", interface["public-key"].as_str()),
        ("Address", peer["client-address"].as_str()),
        ("DNS", "192.0.2.53"),
        ("Endpoint", "198.51.100.9:51827"),
    ] {
        assert!(matches_field(config, field, value), "{version}: unexpected {field}");
    }
    Ok(())
}

/// Exercise the remaining version-specific mutations against a populated row and its control.
async fn check_peer_changes(client: &Client, version: &str, rows: &[Row]) -> Result<(), Error> {
    if version == "7.25" || version.starts_with("7.25.") {
        let id = &rows[1][".id"];
        client
            .call(
                "/interface/wireguard/peers/set",
                &[("numbers", Some(id)), ("client-listen-port", Some("51921"))],
            )
            .await?;
        let changed = client.call(PEERS, &[]).await?;
        assert!(changed[0] == rows[0] && changed[1]["client-listen-port"] == "51921");
        client
            .call(
                "/interface/wireguard/peers/unset",
                &[("numbers", Some(id)), ("value-name", Some("client-listen-port"))],
            )
            .await?;
        assert!(client.call(PEERS, &[]).await? == rows);
    }
    if matches!(version, "7.23.8" | "7.24.6") {
        let peer = &rows[1];
        client
            .call(
                "/interface/wireguard/peers/reset",
                &[
                    ("numbers", Some(&peer[".id"])),
                    ("interface", Some("audit-wg")),
                    ("public-key", Some(&peer["public-key"])),
                    ("allowed-address", Some(&peer["allowed-address"])),
                    ("comment", Some("audit-after-reset")),
                    ("client-dns", Some("192.0.2.54")),
                ],
            )
            .await?;
        let after = client.call(PEERS, &[]).await?;
        assert!(after.len() == 2 && after[0] == rows[0]);
        assert!(after[1][".id"] == peer[".id"] && after[1]["comment"] == "audit-after-reset");
        assert!(after[1]["client-dns"] == "192.0.2.54" && peer["client-dns"] == "192.0.2.53");
    }
    Ok(())
}

async fn exercise(client: &Client, version: &str) -> Result<(), Error> {
    assert!(client.call(INTERFACES, &[]).await?.is_empty());
    assert!(client.call(PEERS, &[]).await?.is_empty());
    client
        .call(
            "/interface/wireguard/add",
            &[
                ("name", Some("audit-wg")),
                ("disabled", Some("yes")),
                ("listen-port", Some("51827")),
            ],
        )
        .await?;
    let interfaces = client.call(INTERFACES, &[]).await?;
    assert_eq!(interfaces.len(), 1);
    for (index, address) in ["192.0.2.21/32", "192.0.2.22/32"].into_iter().enumerate() {
        let name = format!("audit-peer-{index}");
        client
            .call(
                "/interface/wireguard/peers/add",
                &[
                    ("name", Some(&name)),
                    ("interface", Some("audit-wg")),
                    ("allowed-address", Some(address)),
                    ("client-address", Some(address)),
                    ("client-endpoint", Some("198.51.100.9")),
                    ("client-dns", Some("192.0.2.53")),
                    ("private-key", Some("auto")),
                ],
            )
            .await?;
    }
    let mut rows = client.call(PEERS, &[]).await?;
    assert_eq!(rows.len(), 2);
    assert!(rows[0]["private-key"] != rows[1]["private-key"] && rows[0]["client-address"] != rows[1]["client-address"]);
    for peer in &rows {
        check_client(client, version, peer, &interfaces[0]).await?;
    }
    assert!(client.call(PEERS, &[]).await? == rows);
    client
        .call(
            "/interface/wireguard/peers/move",
            &[
                ("numbers", Some(&rows[1][".id"])),
                ("destination", Some(&rows[0][".id"])),
            ],
        )
        .await?;
    rows.swap(0, 1);
    assert!(client.call(PEERS, &[]).await? == rows);
    check_peer_changes(client, version, &rows).await?;
    assert!(client.call(INTERFACES, &[]).await? == interfaces);
    for row in rows {
        client
            .call("/interface/wireguard/peers/remove", &[("numbers", Some(&row[".id"]))])
            .await?;
    }
    client
        .call(
            "/interface/wireguard/remove",
            &[("numbers", Some(&interfaces[0][".id"]))],
        )
        .await?;
    assert!(client.call(PEERS, &[]).await?.is_empty());
    assert!(client.call(INTERFACES, &[]).await?.is_empty());
    Ok(())
}

#[test]
#[ignore = "Boots disposable RouterOS v7 guests with private client configurations"]
fn wireguard_client_catalog() {
    let template = ScenarioConfig::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/menu-batch.toml"),
    )
    .unwrap();
    let versions: Vec<_> = ROUTEROS_VERSIONS
        .iter()
        .filter(|v| v.as_str().starts_with("7."))
        .collect();
    for batch in versions.chunks(12) {
        thread::scope(|scope| {
            for &version in batch {
                let mut config = template.clone();
                config.devices[0].version = *version;
                scope.spawn(move || {
                    Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            let guest = Scenario::spawn(&config).await.unwrap();
                            let device = &guest.devices()[0];
                            assert!(device.target().address.ip().is_loopback());
                            let client = device.client().await.unwrap();
                            let result = timeout(Duration::from_secs(90), exercise(&client, version.as_str())).await;
                            assert!(
                                matches!(result, Ok(Ok(()))),
                                "{}: peer fixture failed",
                                version.as_str()
                            );
                            println!("Verified WireGuard peers {}", version.as_str());
                        });
                });
            }
        });
    }
}
