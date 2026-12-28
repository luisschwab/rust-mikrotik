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
