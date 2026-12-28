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
