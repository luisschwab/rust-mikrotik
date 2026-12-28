// SPDX-License-Identifier: MIT OR Apache-2.0

//! Distinguish lease renewal from release/rebind and static conversion.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_types::api::ip::Ipv6DhcpClient;
use mikrotik_types::api::ip::Ipv6DhcpServerBinding;
use mikrotik_types::api::ip::Ipv6Pool;
use tokio::time::sleep;
use tokio::time::timeout;

use super::RECEIVED_POOL;
use super::call;
use super::readback::bound;
use super::readback::effects;
use super::readback::lease;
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

/// Bound each lease transition separately.
const DEADLINE: Duration = Duration::from_secs(30);

/// Require renewed lifetimes, release effects, and static binding identity.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    for action in ["renew", "release"] {
        sleep(Duration::from_secs(2)).await;
        let (_, before) = bound(client, version, report).await?;
        let old_pool = pool(client, version, report).await?;
        let client_id = before
            .id
            .as_ref()
            .ok_or_else(|| missing("/ipv6/dhcp-client/print"))?
            .to_string();
        let command = format!("/ipv6/dhcp-client/{action}");
        call(client, &command, &[("numbers", Some(&client_id))]).await?;
        timeout(DEADLINE, async {
            loop {
                let (raw, after) = bound(client, version, report).await?;
                let new_pool = pool(client, version, report).await?;
                if refreshed(&before, &after)
                    && (action != "release"
                        || (old_pool.id.is_some() && new_pool.id.is_some() && old_pool.id != new_pool.id))
                {
                    let prefix = after
                        .prefix
                        .as_ref()
                        .ok_or_else(|| missing("/ipv6/dhcp-client/print"))?
                        .prefix();
                    let duid = after.duid.as_ref().ok_or_else(|| missing("/ipv6/dhcp-client/print"))?;
                    lease(server, version, prefix, duid, report).await?;
                    effects(client, server, version, prefix, report, commands).await?;
                    refresh(
                        &mut commands[0],
                        evidence::<Ipv6DhcpClient>(
                            "/ipv6/dhcp-client/print",
                            &raw,
                            CommandExercise::Read { rows: raw.len() },
                            2,
                        ),
                    );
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
        commands[0].push(mutation(&command, if action == "release" { 3 } else { 2 }));
    }
    let (_, client_binding) = bound(client, version, report).await?;
    let prefix = client_binding
        .prefix
        .as_ref()
        .ok_or_else(|| missing("/ipv6/dhcp-client/print"))?
        .prefix();
    let duid = client_binding
        .duid
        .as_ref()
        .ok_or_else(|| missing("/ipv6/dhcp-client/print"))?;
    let (_, before) = lease(server, version, prefix, duid, report).await?;
    let id = before
        .id
        .as_ref()
        .ok_or_else(|| missing("/ipv6/dhcp-server/binding/print"))?
        .to_string();
    if before.dynamic != Some(true) {
        return Err(missing("/ipv6/dhcp-server/binding/make-static"));
    }
    call(
        server,
        "/ipv6/dhcp-server/binding/make-static",
        &[("numbers", Some(&id))],
    )
    .await?;
    let (raw, after) = lease(server, version, prefix, duid, report).await?;
    if !made_static(&before, &after) {
        return Err(missing("/ipv6/dhcp-server/binding/make-static"));
    }
    refresh(
        &mut commands[1],
        evidence::<Ipv6DhcpServerBinding>(
            "/ipv6/dhcp-server/binding/print",
            &raw,
            CommandExercise::Read { rows: raw.len() },
            2,
        ),
    );
    commands[1].push(mutation("/ipv6/dhcp-server/binding/make-static", 2));
    Ok(())
}

/// A bound row alone is insufficient: the lifetime must reset on the same client.
fn refreshed(before: &Ipv6DhcpClient, after: &Ipv6DhcpClient) -> bool {
    before.id.is_some()
        && before.id == after.id
        && before.duid.is_some()
        && before.duid == after.duid
        && before
            .prefix
            .as_ref()
            .zip(after.prefix.as_ref())
            .is_some_and(|(old, new)| {
                old.prefix() == new.prefix() && new.expires_after().as_duration() > old.expires_after().as_duration()
            })
}

/// Static conversion must preserve the captured binding identity and network.
fn made_static(before: &Ipv6DhcpServerBinding, after: &Ipv6DhcpServerBinding) -> bool {
    before.id.is_some()
        && before.id == after.id
        && before.address.is_some()
        && before.address == after.address
        && before.duid.is_some()
        && before.duid == after.duid
        && before.dynamic == Some(true)
        && after.dynamic == Some(false)
}

/// Release destroys and recreates the client's dynamic pool on both captured heads.
async fn pool(client: &Client, version: &str, report: &mut SchemaAuditReport) -> Result<Ipv6Pool> {
    let raw = call(client, "/ipv6/pool/print", &[]).await?;
    record::<Ipv6Pool>(report, version, "/ipv6/pool/print", &raw)?
        .into_iter()
        .find(|row| row.name.as_deref() == Some(RECEIVED_POOL) && row.dynamic == Some(true))
        .ok_or_else(|| missing("/ipv6/pool/print"))
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Capture {
        router_os_version: String,
        phase: String,
        command: String,
        rows: Vec<Row>,
    }

    #[test]
    fn captured_controls_require_lifetime_reset_pool_replacement_and_static_identity() {
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-dhcpv6-controls.json"
        ))
        .unwrap();
        for version in ["6.49.22", "7.24.5"] {
            let row = |phase: &str, command: &str| {
                &captures
                    .iter()
                    .find(|c| c.router_os_version == version && c.phase == phase && c.command == command)
                    .unwrap()
                    .rows[0]
            };
            let before: Ipv6DhcpClient = mikrotik_types::deserialize(row("bound", "/ipv6/dhcp-client/print")).unwrap();
            let renewed: Ipv6DhcpClient = mikrotik_types::deserialize(row("renew", "/ipv6/dhcp-client/print")).unwrap();
            assert!(refreshed(&before, &renewed));
            assert!(!refreshed(&before, &before));
            let old_pool: Ipv6Pool = mikrotik_types::deserialize(row("renew", "/ipv6/pool/print")).unwrap();
            let rebound_pool: Ipv6Pool = mikrotik_types::deserialize(row("release", "/ipv6/pool/print")).unwrap();
            assert!(old_pool.id.is_some());
            assert!(rebound_pool.id.is_some());
            assert_ne!(old_pool.id, rebound_pool.id);
            let before: Ipv6DhcpServerBinding =
                mikrotik_types::deserialize(row("release", "/ipv6/dhcp-server/binding/print")).unwrap();
            let after: Ipv6DhcpServerBinding =
                mikrotik_types::deserialize(row("make-static", "/ipv6/dhcp-server/binding/print")).unwrap();
            assert!(made_static(&before, &after));
            assert!(!made_static(&before, &before));
            let mut unrelated = after;
            unrelated.duid = None;
            assert!(!made_static(&before, &unrelated));
        }
    }
}
