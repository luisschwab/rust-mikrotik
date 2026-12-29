// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static lease options must create an owned queue and both dynamic address lists.

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_types::api::ip::DhcpLease;
use mikrotik_types::api::ip::FirewallAddressListEntry;
use mikrotik_types::api::queue::SimpleQueue;
use mikrotik_types::primitives::FirewallAddressListName;
use mikrotik_types::primitives::MacAddress;
use tokio::time::sleep;
use tokio::time::timeout;

use super::argument;
use super::call;
use super::readback::bound;
use super::readback::lease;
use super::readback::missing;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::peers::evidence;
use crate::schema_audit::peers::record;

/// Owned names whose addresses must match the active static lease.
const LISTS: [&str; 2] = ["audit-dhcp-one", "audit-dhcp-two"];
/// Bound asynchronous lease and queue updates independently.
const DEADLINE: Duration = Duration::from_secs(30);

/// Keep an unsupported argument visible without losing independently verified settings.
pub(super) async fn collect(
    client: &Client,
    server: &Client,
    version: &str,
    mac: MacAddress,
    report: &mut SchemaAuditReport,
    commands: &mut [Vec<CommandCoverage>; 2],
) -> Result<()> {
    let (_, before) = lease(server, version, mac, report).await?;
    let id = before.id.ok_or_else(|| missing("/ip/dhcp-server/lease/print"))?;
    let number = id.to_string();
    let command = "/ip/dhcp-server/lease/set";
    let (mut entry, queue_type) = argument::probe(server, command, &number, "queue-type", "default-small").await?;
    let attributes = [
        ("numbers", Some(number.as_str())),
        ("lease-time", Some("3m")),
        ("rate-limit", Some("1M/2M")),
        ("address-lists", Some("audit-dhcp-one,audit-dhcp-two")),
        ("always-broadcast", Some("yes")),
        ("use-src-mac", Some("yes")),
        ("allow-dual-stack-queue", Some("no")),
    ];
    call(server, command, &attributes).await?;
    // v6 applies address-list changes when the lease binds again, not on renewal.
    let (_, binding) = bound(client, version, report).await?;
    let client_id = binding.id.ok_or_else(|| missing("/ip/dhcp-client/print"))?.to_string();
    call(client, "/ip/dhcp-client/release", &[("numbers", Some(&client_id))]).await?;
    let (_, binding) = bound(client, version, report).await?;
    let address = binding
        .address
        .ok_or_else(|| missing("/ip/dhcp-client/print"))?
        .address()
        .to_string();
    let (raw, after) = lease(server, version, mac, report).await?;
    if after.id.as_ref() != Some(&id) || !configured(&after, queue_type) {
        return Err(missing(command));
    }
    let fresh = evidence::<DhcpLease>(
        "/ip/dhcp-server/lease/print",
        &raw,
        CommandExercise::Read { rows: raw.len() },
        6,
    );
    if let Some(previous) = commands[1].iter_mut().find(|entry| entry.command == fresh.command) {
        previous.observed_fields.extend(fresh.observed_fields);
        previous.modeled_fields = fresh.modeled_fields;
        previous.unobserved_model_fields = previous
            .modeled_fields
            .difference(&previous.observed_fields)
            .cloned()
            .collect();
        previous.assertions += 6;
    } else {
        commands[1].push(fresh);
    }
    effects(server, version, &address, report, &mut commands[1]).await?;
    entry.assertions += 9;
    entry.exercise = CommandExercise::ProbedMutation {
        assertions: entry.assertions,
    };
    entry
        .verified_arguments
        .extend(attributes.iter().map(|(name, _)| (*name).to_owned()));
    if queue_type {
        entry.verified_arguments.insert("queue-type".to_owned());
    }
    commands[1].push(entry);
    Ok(())
}

/// Require the configured policy on the same active owned reservation.
fn configured(lease: &DhcpLease, queue_type: bool) -> bool {
    lease.dynamic == Some(false)
        && lease
            .lease_time
            .as_ref()
            .is_some_and(|time| time.as_duration() == Duration::from_secs(180))
        && lease.rate_limit.as_deref() == Some("1M/2M")
        && lease
            .address_lists
            .iter()
            .map(FirewallAddressListName::as_str)
            .eq(LISTS)
        && lease.always_broadcast == Some(true)
        && lease.use_src_mac == Some(true)
        && lease.allow_dual_stack_queue == Some(false)
        && (!queue_type
            || lease
                .queue_type
                .as_ref()
                .is_some_and(|name| name.as_str() == "default-small"))
}

/// A queue or address list for another host cannot establish this lease's effects.
async fn effects(
    server: &Client,
    version: &str,
    address: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let target = format!("{address}/32");
    timeout(DEADLINE, async {
        loop {
            let queues = call(server, "/queue/simple/print", &[]).await?;
            let queue_matches = record::<SimpleQueue>(report, version, "/queue/simple/print", &queues)?
                .iter()
                .any(|queue| {
                    queue.dynamic == Some(true)
                        && queue.invalid == Some(false)
                        && queue.target.as_deref() == Some(target.as_str())
                        && queue.max_limit.as_deref() == Some("1000000/2000000")
                        && queue.queue.as_deref() == Some("default-small/default-small")
                });
            let lists = call(server, "/ip/firewall/address-list/print", &[]).await?;
            let rows = record::<FirewallAddressListEntry>(report, version, "/ip/firewall/address-list/print", &lists)?;
            let lists_match = LISTS.iter().all(|name| {
                rows.iter().any(|row| {
                    row.list.as_deref() == Some(*name)
                        && row.dynamic == Some(true)
                        && row.address.as_deref() == Some(address)
                })
            });
            if queue_matches && lists_match {
                commands.push(evidence::<SimpleQueue>(
                    "/queue/simple/print",
                    &queues,
                    CommandExercise::Read { rows: queues.len() },
                    3,
                ));
                commands.push(evidence::<FirewallAddressListEntry>(
                    "/ip/firewall/address-list/print",
                    &lists,
                    CommandExercise::Read { rows: lists.len() },
                    2,
                ));
                break Result::Ok(());
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: "/ip/dhcp-server/lease/set".to_owned(),
        duration: DEADLINE,
    })?
}

#[cfg(test)]
mod tests {
    use mikrotik_common::row::Row;
    use serde::Deserialize;

    use super::configured;

    #[test]
    fn captured_static_policies_require_all_options_and_version_specific_queue_type() {
        #[derive(Deserialize)]
        struct Capture {
            router_os_version: String,
            command: String,
            rows: Vec<Row>,
        }
        let captures: Vec<Capture> = serde_json::from_str(include_str!(
            "../../../../../mikrotik-types/tests/fixtures/chr-dhcp-static.json"
        ))
        .unwrap();
        let mut checked = 0;
        for capture in captures
            .into_iter()
            .filter(|capture| capture.command == "/ip/dhcp-server/lease/print")
        {
            let required_queue = capture.router_os_version.starts_with('7');
            let raw = &capture.rows[0];
            let lease = mikrotik_types::deserialize(raw).unwrap();
            assert!(configured(&lease, required_queue));
            for field in [
                "rate-limit",
                "lease-time",
                "address-lists",
                "always-broadcast",
                "use-src-mac",
                "allow-dual-stack-queue",
            ] {
                let mut sparse = raw.clone();
                sparse.remove(field);
                let lease = mikrotik_types::deserialize(&sparse).unwrap();
                assert!(!configured(&lease, required_queue));
            }
            let mut wrong = raw.clone();
            wrong.insert("dynamic".to_owned(), "true".to_owned());
            assert!(!configured(
                &mikrotik_types::deserialize(&wrong).unwrap(),
                required_queue
            ));
            checked += 1;
        }
        assert_eq!(checked, 2);
    }
}
