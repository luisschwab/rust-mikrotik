// SPDX-License-Identifier: MIT OR Apache-2.0

//! Remove host-provided DNS fallback during the owned-server fixture, then restore it.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_types::api::ip::DhcpClient;
use mikrotik_types::api::ip::Dns;
use tokio::time::sleep;
use tokio::time::timeout;

use super::call;
use super::mismatch;
use super::read;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;

/// Native DHCP configurations stay private; only their actual field shapes enter reports.
pub(super) struct Upstream {
    /// Original configurations, including actual constructor-independent IDs.
    clients: Vec<DhcpClient>,
}

impl Upstream {
    /// Capture every existing DHCP row before changing its peer-DNS switch.
    pub(super) async fn capture(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<Self> {
        let clients = read::<DhcpClient>(client, "/ip/dhcp-client/print", version, report).await?;
        if clients.iter().any(|row| row.id.is_none() || row.use_peer_dns.is_none()) {
            return Err(mismatch(
                "/ip/dhcp-client/print",
                "DHCP DNS ownership or switch is missing",
            ));
        }
        Ok(Self { clients })
    }

    /// No resolve may run until all host-provided dynamic DNS servers disappear.
    pub(super) async fn disable(&self, client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<()> {
        self.apply(client, false).await?;
        let duration = Duration::from_secs(10);
        timeout(duration, async {
            loop {
                let rows = read::<Dns>(client, "/ip/dns/print", version, report).await?;
                if rows.len() == 1 && rows[0].dynamic_servers.is_empty() {
                    break Ok::<_, Error>(());
                }
                sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| mismatch("/ip/dns/print", "dynamic DNS fallback did not disappear"))?
    }

    /// Restore peer-DNS switches while checking the independent DHCP configuration.
    pub(super) async fn restore(&self, client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<()> {
        self.apply(client, true).await?;
        let rows = read::<DhcpClient>(client, "/ip/dhcp-client/print", version, report).await?;
        if rows.len() != self.clients.len()
            || !self.clients.iter().all(|old| {
                rows.iter().any(|new| {
                    new.id == old.id
                        && new.interface == old.interface
                        && new.use_peer_dns == old.use_peer_dns
                        && new.use_peer_ntp == old.use_peer_ntp
                        && new.disabled == old.disabled
                        && new.add_default_route == old.add_default_route
                        && new.default_route_distance == old.default_route_distance
                })
            })
        {
            return Err(mismatch(
                "/ip/dhcp-client/set",
                "DHCP configuration was not preserved and restored",
            ));
        }
        Ok(())
    }

    /// Select actual native IDs and never change address, gateway, lease or management reachability.
    async fn apply(&self, client: &Client, restore: bool) -> Result<()> {
        for row in &self.clients {
            let id = row
                .id
                .as_ref()
                .ok_or_else(|| mismatch("/ip/dhcp-client/set", "owned DHCP ID missing"))?;
            let value = if restore && row.use_peer_dns == Some(true) {
                "yes"
            } else {
                "no"
            };
            call(
                client,
                "/ip/dhcp-client/set",
                &[("numbers", Some(id.as_str())), ("use-peer-dns", Some(value))],
            )
            .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn restore_preserves_individual_peer_dns_settings_by_native_id() {
        const ROWS: &[&[&str]] = &[
            &["!re", "=.id=*A", "=interface=ether1", "=use-peer-dns=true"],
            &["!re", "=.id=*B", "=interface=ether2", "=use-peer-dns=false"],
        ];
        let router = Router::start(vec![
            Exchange::reply("/ip/dhcp-client/print", ROWS),
            Exchange::reply("/ip/dhcp-client/set", &[]),
            Exchange::reply("/ip/dhcp-client/set", &[]),
            Exchange::reply("/ip/dns/print", &[&["!re"]]),
            Exchange::reply("/ip/dhcp-client/set", &[]),
            Exchange::reply("/ip/dhcp-client/set", &[]),
            Exchange::reply("/ip/dhcp-client/print", ROWS),
        ])
        .await;
        let client = router.client().await;
        let mut report = SchemaAuditReport::default();
        let version = "7.24.8";
        let upstream = Upstream::capture(&client, version, &mut report).await.unwrap();
        upstream.disable(&client, version, &mut report).await.unwrap();
        upstream.restore(&client, version, &mut report).await.unwrap();
        let requests = router.requests().await;
        for (index, id, value) in [(1, "*A", "no"), (2, "*B", "no"), (4, "*A", "yes"), (5, "*B", "no")] {
            assert_eq!(requests[index].len(), 3);
            assert!(requests[index].contains(&format!("=numbers={id}")));
            assert!(requests[index].contains(&format!("=use-peer-dns={value}")));
        }
    }

    #[tokio::test]
    async fn restoring_peer_dns_cannot_mask_a_changed_management_route() {
        let print = "/ip/dhcp-client/print";
        let router = Router::start(vec![
            Exchange::reply(
                print,
                &[&[
                    "!re",
                    "=.id=*1",
                    "=interface=ether1",
                    "=use-peer-dns=true",
                    "=add-default-route=yes",
                ]],
            ),
            Exchange::reply("/ip/dhcp-client/set", &[]),
            Exchange::reply(
                print,
                &[&[
                    "!re",
                    "=.id=*1",
                    "=interface=ether1",
                    "=use-peer-dns=true",
                    "=add-default-route=no",
                ]],
            ),
        ])
        .await;
        let client = router.client().await;
        let mut report = SchemaAuditReport::default();
        let upstream = Upstream::capture(&client, "7.24.5", &mut report).await.unwrap();
        let error = upstream.restore(&client, "7.24.5", &mut report).await.unwrap_err();
        assert!(matches!(error,Error::StateMismatch{command,..} if command=="/ip/dhcp-client/set"));
        assert_eq!(router.requests().await.len(), 3);
    }
}
