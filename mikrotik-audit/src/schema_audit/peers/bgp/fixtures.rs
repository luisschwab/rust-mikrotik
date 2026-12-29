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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn peers_advertise_their_own_prefix_and_target_the_opposite_as() {
        for (index, version, advertise, peer) in [
            (0, "6.49.18", "/routing/bgp/network/add", "/routing/bgp/peer/add"),
            (
                1,
                "7.24.8",
                "/ip/firewall/address-list/add",
                "/routing/bgp/connection/add",
            ),
        ] {
            let router = Router::start(vec![
                Exchange::reply("/routing/bgp/instance/add", &[]),
                Exchange::reply("/ip/route/add", &[]),
                Exchange::reply(advertise, &[]),
                Exchange::reply(peer, &[]),
            ])
            .await;
            configure(&router.client().await, version, index).await.unwrap();
            let requests = router.requests().await;
            if index == 0 {
                assert!(requests[1].contains(&"=type=blackhole".into()));
                assert!(requests[2].contains(&"=network=198.51.100.0/24".into()));
                assert!(requests[3].contains(&"=remote-address=192.0.2.2".into()));
                assert!(requests[3].contains(&"=remote-as=65002".into()));
            } else {
                assert!(requests[1].contains(&"=blackhole=yes".into()));
                assert!(requests[2].contains(&"=address=198.51.101.0/24".into()));
                assert!(requests[3].contains(&"=remote.address=192.0.2.1".into()));
                assert!(requests[3].contains(&"=remote.as=65001".into()));
                assert!(requests[3].contains(&format!("=output.network={NETWORKS}")));
            }
        }
    }
}
