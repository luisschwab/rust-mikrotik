// SPDX-License-Identifier: MIT OR Apache-2.0

//! Seed one DHCP server on the owned link without changing management routing.

use mikrotik_client::Client;

use super::HOSTNAME;
use super::SERVER;
use super::call;
use crate::Result;

/// Public fixture program; native captures confirm this text on both v6 and v7.
pub(super) const LEASE_SCRIPT: &str = ":put \"owned-dhcp-lease-fixture\"";

/// Allocate only from a documentation subnet on the owned virtual link.
pub(super) async fn configure(client: &Client, server: &Client, version: &str) -> Result<()> {
    call(client, "/system/identity/set", &[("name", Some(HOSTNAME))]).await?;
    call(
        server,
        "/ip/address/add",
        &[("address", Some("198.51.100.1/24")), ("interface", Some("ether2"))],
    )
    .await?;
    call(
        server,
        "/ip/pool/add",
        &[
            ("name", Some("audit-live-dhcp-pool")),
            ("ranges", Some("198.51.100.10-198.51.100.20")),
        ],
    )
    .await?;
    call(
        server,
        "/ip/dhcp-server/network/add",
        &[
            ("address", Some("198.51.100.0/24")),
            ("gateway", Some("198.51.100.1")),
            ("dns-server", Some("198.51.100.1,198.51.100.2")),
            ("ntp-server", Some("198.51.100.1,198.51.100.2")),
            ("wins-server", Some("198.51.100.3")),
            ("caps-manager", Some("198.51.100.4,198.51.100.5")),
            ("domain", Some("audit.invalid")),
        ],
    )
    .await?;
    call(
        server,
        "/ip/dhcp-server/add",
        &[
            ("name", Some(SERVER)),
            ("interface", Some("ether2")),
            ("address-pool", Some("audit-live-dhcp-pool")),
            ("lease-time", Some("2m")),
            ("lease-script", Some(LEASE_SCRIPT)),
            ("disabled", Some("no")),
        ],
    )
    .await?;
    if version.starts_with('7') {
        call(
            server,
            "/ip/dhcp-server/set",
            &[
                ("numbers", Some(SERVER)),
                ("address-lists", Some("auditCaptureBound,auditCapturePeer")),
            ],
        )
        .await?;
    }
    call(
        client,
        "/ip/dhcp-client/add",
        &[
            ("interface", Some("ether2")),
            ("add-default-route", Some("no")),
            ("use-peer-dns", Some("no")),
            ("use-peer-ntp", Some("no")),
            ("disabled", Some("no")),
        ],
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn lease_fixture_leaves_management_settings_alone_on_both_versions() {
        for version in ["6.49.18", "7.24.8"] {
            let client = Router::start(vec![
                Exchange::reply("/system/identity/set", &[]),
                Exchange::reply("/ip/dhcp-client/add", &[]),
            ])
            .await;
            let mut script = vec![
                Exchange::reply("/ip/address/add", &[]),
                Exchange::reply("/ip/pool/add", &[]),
                Exchange::reply("/ip/dhcp-server/network/add", &[]),
                Exchange::reply("/ip/dhcp-server/add", &[]),
            ];
            if version.starts_with('7') {
                script.push(Exchange::reply("/ip/dhcp-server/set", &[]));
            }
            let server = Router::start(script).await;
            configure(&client.client().await, &server.client().await, version)
                .await
                .unwrap();
            let requests = client.requests().await;
            for arg in [
                "=interface=ether2",
                "=add-default-route=no",
                "=use-peer-dns=no",
                "=use-peer-ntp=no",
            ] {
                assert!(requests[1].contains(&arg.to_owned()));
            }
            let requests = server.requests().await;
            assert!(requests[3].contains(&format!("=lease-script={LEASE_SCRIPT}")));
            if let Some(update) = requests.get(4) {
                assert!(update.contains(&format!("=numbers={SERVER}")));
                assert!(update.contains(&"=address-lists=auditCaptureBound,auditCapturePeer".into()));
            }
        }
    }
}
