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
