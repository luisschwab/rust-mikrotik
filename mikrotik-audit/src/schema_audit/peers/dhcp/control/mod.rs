// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify lease lifetime refresh, observable release, and static conversion.
mod release;
use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_types::primitives::MacAddress;
use tokio::time::sleep;
use tokio::time::timeout;

use super::call;
use super::readback::bound;
use super::readback::lease;
use super::readback::missing;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::peers::numbered_mutation as mutation;

/// Bound each observed runtime transition independently.
const DEADLINE: Duration = Duration::from_secs(30);

/// Control only IDs read from the exact owned interface and active server lease.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    mac: MacAddress,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    for action in ["renew", "release"] {
        // Let the lifetime count down so an unchanged bound row cannot pass.
        sleep(Duration::from_secs(2)).await;
        let (_, before) = bound(client, version, report).await?;
        let (_, previous_lease) = lease(server, version, mac, report).await?;
        let id = before.id.ok_or_else(|| missing("/ip/dhcp-client/print"))?;
        if previous_lease.id.is_none() {
            return Err(missing("/ip/dhcp-server/lease/print"));
        }
        let previous = before
            .expires_after
            .ok_or_else(|| missing("/ip/dhcp-client/print"))?
            .as_duration();
        let number = id.to_string();
        let command = format!("/ip/dhcp-client/{action}");
        if action == "release" {
            release::exercise(client, server, version, &id, report, &mut commands[1]).await?;
        } else {
            call(client, &command, &[("numbers", Some(&number))]).await?;
        }
        timeout(DEADLINE, async {
            loop {
                let (_, after) = bound(client, version, report).await?;
                let (_, current_lease) = lease(server, version, mac, report).await?;
                let refreshed = after.id.as_ref() == Some(&id)
                    && after
                        .expires_after
                        .as_ref()
                        .is_some_and(|expiry| expiry.as_duration() > previous);
                let same_address = after
                    .address
                    .as_ref()
                    .is_some_and(|prefix| Some(prefix.address()) == current_lease.active_address);
                if refreshed && same_address {
                    break Result::Ok(());
                }
                sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.clone(),
            duration: DEADLINE,
        })??;
        commands[0].push(mutation(&command, 2));
    }
    let (_, before) = lease(server, version, mac, report).await?;
    let id = before.id.ok_or_else(|| missing("/ip/dhcp-server/lease/print"))?;
    if before.dynamic != Some(true) {
        return Err(missing("/ip/dhcp-server/lease/print"));
    }
    let number = id.to_string();
    let command = "/ip/dhcp-server/lease/make-static";
    call(server, command, &[("numbers", Some(&number))]).await?;
    let (_, after) = lease(server, version, mac, report).await?;
    if after.id != Some(id) || after.dynamic != Some(false) {
        return Err(missing(command));
    }
    commands[1].push(mutation(command, 2));
    super::static_lease::collect(client, server, version, mac, report, commands).await?;
    super::reconfigure::collect(client, server, version, mac, report, commands).await
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[derive(Deserialize)]
    struct Binding {
        router_os_version: String,
        row: Row,
    }

    #[derive(Deserialize)]
    struct Capture {
        command: String,
        router_os_version: String,
        rows: Vec<Row>,
    }

    #[tokio::test]
    async fn renewal_requires_a_longer_lifetime_and_failed_release_still_restores_the_server() {
        let version = "7.24.5";
        let bindings: Vec<Binding> = serde_json::from_str(include_str!(
            "../../../../../../mikrotik-types/tests/fixtures/chr-dhcp-client-caps-managers.json"
        ))
        .unwrap();
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../../mikrotik-types/tests/fixtures/chr-dhcp-live.json"
        ))
        .unwrap();
        let binding = bindings
            .into_iter()
            .find(|c| c.router_os_version == version)
            .unwrap()
            .row;
        let mut old = binding.clone();
        old.insert("expires-after".into(), "1m".into());
        let print = "/ip/dhcp-client/print";
        let lease = "/ip/dhcp-server/lease/print";
        let server_print = "/ip/dhcp-server/print";
        let rows = |path: &str| {
            &captures
                .iter()
                .find(|c| c.router_os_version == version && c.command == path)
                .unwrap()
                .rows
        };
        let mut stopped = rows(server_print).clone();
        stopped[0].insert("disabled".into(), "true".into());
        let bound = || Exchange::rows(print, core::slice::from_ref(&binding));
        let client = Router::start(vec![
            Exchange::rows(print, core::slice::from_ref(&old)),
            Exchange::reply("/ip/dhcp-client/renew", &[]),
            Exchange::rows(print, &[old]),
            bound(),
            bound(),
            bound(),
            bound(),
            Exchange::reply("/ip/dhcp-client/release", &[&["!trap", "=message=release failed"]]),
        ])
        .await;
        let server = Router::start(vec![
            Exchange::rows(lease, rows(lease)),
            Exchange::rows(lease, rows(lease)),
            Exchange::rows(lease, rows(lease)),
            Exchange::rows(lease, rows(lease)),
            Exchange::rows(server_print, rows(server_print)),
            Exchange::reply("/ip/dhcp-server/disable", &[]),
            Exchange::rows(server_print, &stopped),
            Exchange::reply("/ip/dhcp-server/enable", &[]),
            Exchange::rows(server_print, rows(server_print)),
        ])
        .await;
        let mut commands = [Vec::new(), Vec::new()];
        let mut report = SchemaAuditReport::default();
        let mac = rows(lease)[0]["active-mac-address"].parse().unwrap();
        let error = collect(
            &client.client().await,
            &server.client().await,
            version,
            mac,
            &mut report,
            &mut commands,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("/ip/dhcp-client/release"), "{error}");
        assert_eq!(commands[0].len(), 1);
        assert_eq!(commands[0][0].command, "/ip/dhcp-client/renew");
        assert_eq!(commands[1][1].command, "/ip/dhcp-server/enable");
        assert!(report.target_failures.is_empty());
        assert!(client.requests().await[1].contains(&format!("=numbers={}", binding[".id"])));
        let requests = server.requests().await;
        assert_eq!(requests[5][1], requests[7][1]);
    }
}
