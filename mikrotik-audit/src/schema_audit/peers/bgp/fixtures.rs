// SPDX-License-Identifier: MIT OR Apache-2.0

//! Seed one explicitly owned BGP instance, peer, and originated prefix per guest.

use mikrotik_client::Client;

use super::INSTANCE;
use super::NETWORKS;
use super::PEER;
use super::call;
use crate::Result;

/// Documentation prefixes advertised by the two peers.
pub(super) const PREFIXES: [&str; 2] = ["198.51.100.0/24", "198.51.101.0/24"];
/// Fixture addresses on the explicit virtual link.
pub(super) const ADDRESSES: [&str; 2] = ["192.0.2.1", "192.0.2.2"];
/// Private autonomous systems, paired in opposite directions.
const SYSTEMS: [&str; 2] = ["65001", "65002"];

/// Use version-local API syntax, leaving the default BGP instance untouched.
pub(super) async fn configure(client: &Client, version: &str, index: usize) -> Result<()> {
    call(
        client,
        "/routing/bgp/instance/add",
        &[
            ("name", Some(INSTANCE)),
            ("as", Some(SYSTEMS[index])),
            ("router-id", Some(ADDRESSES[index])),
        ],
    )
    .await?;
    let v6 = version.starts_with('6');
    let mode = if v6 {
        ("type", Some("blackhole"))
    } else {
        ("blackhole", Some("yes"))
    };
    call(client, "/ip/route/add", &[("dst-address", Some(PREFIXES[index])), mode]).await?;
    if v6 {
        call(
            client,
            "/routing/bgp/network/add",
            &[("network", Some(PREFIXES[index]))],
        )
        .await?;
        call(
            client,
            "/routing/bgp/peer/add",
            &[
                ("name", Some(PEER)),
                ("instance", Some(INSTANCE)),
                ("remote-address", Some(ADDRESSES[1 - index])),
                ("remote-as", Some(SYSTEMS[1 - index])),
            ],
        )
        .await?;
    } else {
        call(
            client,
            "/ip/firewall/address-list/add",
            &[("list", Some(NETWORKS)), ("address", Some(PREFIXES[index]))],
        )
        .await?;
        call(
            client,
            "/routing/bgp/connection/add",
            &[
                ("name", Some(PEER)),
                ("instance", Some(INSTANCE)),
                ("remote.address", Some(ADDRESSES[1 - index])),
                ("remote.as", Some(SYSTEMS[1 - index])),
                ("local.role", Some("ebgp")),
                ("output.network", Some(NETWORKS)),
                ("output.keep-sent-attributes", Some("yes")),
            ],
        )
        .await?;
    }
    Ok(())
}
