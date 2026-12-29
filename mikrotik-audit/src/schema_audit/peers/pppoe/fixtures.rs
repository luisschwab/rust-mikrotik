// SPDX-License-Identifier: MIT OR Apache-2.0

//! Establish one authenticated connection on the owned Ethernet link.

use mikrotik_client::Client;

use super::CLIENT;
use super::USER;
use super::call;
use crate::Result;

/// Explicit endpoint addresses avoid pool allocation or changes to management routing.
pub(super) async fn configure(client: &Client, server: &Client) -> Result<()> {
    call(
        server,
        "/ppp/secret/add",
        &[
            ("name", Some(USER)),
            ("password", Some("owned-pppoe-fixture")),
            ("service", Some("pppoe")),
            ("local-address", Some("198.51.100.1")),
            ("remote-address", Some("198.51.100.2")),
        ],
    )
    .await?;
    call(
        server,
        "/interface/pppoe-server/server/add",
        &[
            ("interface", Some("ether2")),
            ("service-name", Some(USER)),
            ("authentication", Some("pap")),
            ("disabled", Some("no")),
        ],
    )
    .await?;
    call(
        client,
        "/interface/pppoe-client/add",
        &[
            ("name", Some(CLIENT)),
            ("interface", Some("ether2")),
            ("user", Some(USER)),
            ("password", Some("owned-pppoe-fixture")),
            ("service-name", Some(USER)),
            ("allow", Some("pap")),
            ("add-default-route", Some("no")),
            ("use-peer-dns", Some("no")),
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
    async fn endpoints_share_the_service_and_keep_the_management_route() {
        let client = Router::start(vec![Exchange::reply("/interface/pppoe-client/add", &[])]).await;
        let server = Router::start(vec![
            Exchange::reply("/ppp/secret/add", &[]),
            Exchange::reply("/interface/pppoe-server/server/add", &[]),
        ])
        .await;
        configure(&client.client().await, &server.client().await).await.unwrap();
        let server = server.requests().await;
        let client = client.requests().await;
        assert!(server[0].contains(&format!("=name={USER}")));
        assert!(client[0].contains(&format!("=user={USER}")));
        for endpoint in [&server[1], &client[0]] {
            assert!(endpoint.contains(&format!("=service-name={USER}")));
            assert!(endpoint.contains(&"=interface=ether2".into()));
        }
        assert!(server[1].contains(&"=authentication=pap".into()));
        assert!(client[0].contains(&"=allow=pap".into()));
        assert!(client[0].contains(&"=add-default-route=no".into()));
        assert!(client[0].contains(&"=use-peer-dns=no".into()));
    }
}
