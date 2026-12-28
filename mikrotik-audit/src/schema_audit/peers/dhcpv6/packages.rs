// SPDX-License-Identifier: MIT OR Apache-2.0

//! Activate the installed v6 IPv6 package only on explicitly owned peer guests.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_types::api::ip::Ipv6Address;
use mikrotik_types::api::system::Package;
use mikrotik_types::primitives::PackageScheduledAction;
use tokio::time::sleep;
use tokio::time::timeout;

use super::call;
use super::readback::missing;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::numbered_mutation as mutation;
use crate::schema_audit::peers::record;
use crate::schema_audit::peers::refresh;

/// Software reboot preserves the runner's owned socket link and disk overlay.
const RESTART_DEADLINE: Duration = Duration::from_secs(120);
/// Package state queried before scheduling and after reboot.
const PRINT: &str = "/system/package/print";

/// Scheduling is not activation; require the installed package after reboot.
pub(in crate::schema_audit) async fn activate(
    guest: &MikrotikD,
    version: &str,
    report: &mut SchemaAuditReport,
    entries: &mut Vec<CommandCoverage>,
) -> Result<Client> {
    let client = guest.client().await?;
    if !version.starts_with('6') {
        return Ok(client);
    }
    let before = package(&client, version, report, entries).await?;
    if before.disabled != Some(true) || before.scheduled.is_some() {
        return Err(missing(PRINT));
    }
    let id = before.id.ok_or_else(|| missing(PRINT))?;
    let number = id.to_string();
    call(&client, "/system/package/enable", &[("numbers", Some(&number))]).await?;
    let pending = package(&client, version, report, entries).await?;
    if pending.id != Some(id.clone())
        || pending.disabled != Some(true)
        || pending.scheduled != Some(PackageScheduledAction::Enable)
    {
        return Err(missing("/system/package/enable"));
    }
    call(&client, "/system/package/unschedule", &[("numbers", Some(&number))]).await?;
    let cancelled = package(&client, version, report, entries).await?;
    if cancelled.id != Some(id.clone()) || cancelled.disabled != Some(true) || cancelled.scheduled.is_some() {
        return Err(missing("/system/package/unschedule"));
    }
    entries.push(mutation("/system/package/unschedule", 2));
    call(&client, "/system/package/enable", &[("numbers", Some(&number))]).await?;
    match call(&client, "/system/reboot", &[]).await {
        Ok(_) | Err(Error::Client(ClientError::ConnectionClosed { .. }) | Error::CommandTimeout { .. }) => {}
        Err(error) => return Err(error),
    }
    drop(client);
    sleep(Duration::from_secs(3)).await;
    let client = timeout(RESTART_DEADLINE, async {
        loop {
            let candidate = guest.client().await?;
            let activated = package(&candidate, version, report, entries).await?;
            if activated.id == Some(id.clone()) && activated.disabled == Some(false) && activated.scheduled.is_none() {
                let raw = call(&candidate, "/ipv6/address/print", &[]).await?;
                record::<Ipv6Address>(report, version, "/ipv6/address/print", &raw)?;
                refresh(
                    entries,
                    evidence::<Ipv6Address>(
                        "/ipv6/address/print",
                        &raw,
                        CommandExercise::Read { rows: raw.len() },
                        1,
                    ),
                );
                break Result::Ok(candidate);
            }
            sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: "/system/reboot".to_owned(),
        duration: RESTART_DEADLINE,
    })??;
    entries.push(mutation("/system/package/enable", 2));
    let mut reboot = mutation("/system/reboot", 2);
    reboot.verified_arguments.clear();
    entries.push(reboot);
    Ok(client)
}

/// Require the selected installed package and exact catalog version at every stage.
async fn package(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    entries: &mut Vec<CommandCoverage>,
) -> Result<Package> {
    let raw = call(client, PRINT, &[]).await?;
    let package = record::<Package>(report, version, PRINT, &raw)?
        .into_iter()
        .find(|row| row.name.as_deref() == Some("ipv6") && row.version.as_ref().is_some_and(|v| v.as_str() == version))
        .ok_or_else(|| missing(PRINT))?;
    refresh(
        entries,
        evidence::<Package>(PRINT, &raw, CommandExercise::Read { rows: raw.len() }, 1),
    );
    Ok(package)
}
