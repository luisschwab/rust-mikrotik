// SPDX-License-Identifier: MIT OR Apache-2.0

//! Dynamic cache eviction witnessed by a DNS server on the owned virtual link.
mod upstream;
use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::RawCallResult;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::ip::Dns;
use mikrotik_types::api::ip::DnsCacheEntry;
use mikrotik_types::api::ip::DnsStaticEntry;
use serde::de::DeserializeOwned;
use tokio::time::sleep;
use tokio::time::timeout;

use super::evidence;
use super::record;
use super::topology;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::inventory::CommandCoverage;
use crate::schema_audit::inventory::CommandExercise;
use crate::schema_audit::inventory::CommandInventory;
use crate::schema_audit::inventory::DiscoveryStatus;

/// Distinct responses prevent a constant completion from satisfying the fixture.
const RECORDS: [(&str, &str); 2] = [
    ("audit-cache-first.test", "198.18.80.1"),
    ("audit-cache-second.test", "198.18.80.2"),
];

/// Resolve two owned remote records, evict their dynamic cache rows, and resolve again.
///
/// Static records on both guests and DNS configuration must survive the flush.
/// No public DNS service is contacted. Cleanup restores settings and deletes only
/// constructor-returned IDs even when the main contract fails.
///
/// # Errors
/// Returns topology, startup, or connection errors. Native and cleanup failures
/// remain in the returned report alongside completed typed evidence.
pub async fn audit_dns_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    topology::version(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    audit_guest(config, &scenario).await
}

/// Reuse an owned pair only after the caller has checked its stable baseline.
pub(super) async fn audit_guest(config: &ScenarioConfig, scenario: &Scenario) -> Result<SchemaAuditReport> {
    let version = topology::version(config)?;
    let mut clients = Vec::new();
    for role in ["peer-client", "peer-server"] {
        clients.push(
            scenario
                .device(role)
                .ok_or_else(|| mismatch("/ip/dns", "owned role missing"))?
                .client()
                .await?,
        );
    }
    let mut report = SchemaAuditReport::default();
    let mut commands = Vec::new();
    let mut settings = Vec::new();
    let mut original = Vec::new();
    let mut upstreams = Vec::new();
    for client in &clients {
        let rows = read::<Dns>(client, "/ip/dns/print", version, &mut report).await?;
        let [row] = rows.as_slice() else {
            return Err(mismatch("/ip/dns/print", "DNS singleton missing"));
        };
        settings.push(row.clone());
        upstreams.push(upstream::Upstream::capture(client, version, &mut report).await?);
        original.push(read::<DnsStaticEntry>(client, "/ip/dns/static/print", version, &mut report).await?);
    }
    let mut owned: [Vec<String>; 2] = [Vec::new(), Vec::new()];
    let result = async {
        for (index, client) in clients.iter().enumerate() {
            upstreams[index].disable(client, version, &mut report).await?;
        }
        collect(&clients, version, &mut report, &mut commands, &mut owned).await
    }
    .await;
    if let Err(error) = result {
        failed(version, &mut report, &error);
    }
    for (index, client) in clients.iter().enumerate() {
        let cleanup = async {
            for id in &owned[index] {
                call(client, "/ip/dns/static/remove", &[("numbers", Some(id))]).await?;
            }
            let servers = settings[index]
                .servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let remote = if settings[index].allow_remote_requests == Some(true) {
                "yes"
            } else {
                "no"
            };
            call(
                client,
                "/ip/dns/set",
                &[("servers", Some(&servers)), ("allow-remote-requests", Some(remote))],
            )
            .await?;
            if read::<DnsStaticEntry>(client, "/ip/dns/static/print", version, &mut report).await? != original[index] {
                return Err(mismatch(
                    "/ip/dns/static/remove",
                    "cleanup changed independent static records",
                ));
            }
            let restored = read::<Dns>(client, "/ip/dns/print", version, &mut report).await?;
            if restored.len() != 1
                || restored[0].servers != settings[index].servers
                || restored[0].allow_remote_requests != settings[index].allow_remote_requests
            {
                return Err(mismatch("/ip/dns/set", "DNS settings were not restored"));
            }
            Ok::<_, Error>(())
        }
        .await;
        if let Err(error) = cleanup {
            failed(version, &mut report, &error);
        }
    }
    for (index, client) in clients.iter().enumerate() {
        if let Err(error) = upstreams[index].restore(client, version, &mut report).await {
            failed(version, &mut report, &error);
        }
    }
    report.inventories.push(CommandInventory {
        router: "peer-client".into(),
        router_os_version: version.into(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands,
    });
    Ok(report)
}

/// Seed native remote answers and a local static peer that eviction must preserve.
async fn collect(
    clients: &[Client],
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
    owned: &mut [Vec<String>; 2],
) -> Result<()> {
    call(
        &clients[1],
        "/ip/dns/set",
        &[("allow-remote-requests", Some("yes")), ("servers", Some("192.0.2.2"))],
    )
    .await?;
    call(&clients[0], "/ip/dns/set", &[("servers", Some("192.0.2.2"))]).await?;
    for (index, name, address) in [
        (1, RECORDS[0].0, RECORDS[0].1),
        (1, RECORDS[1].0, RECORDS[1].1),
        (0, "audit-cache-static-peer.test", "198.18.80.3"),
    ] {
        let result = call(
            &clients[index],
            "/ip/dns/static/add",
            &[("name", Some(name)), ("address", Some(address))],
        )
        .await?;
        owned[index].push(
            result
                .completion
                .get("ret")
                .cloned()
                .ok_or_else(|| mismatch("/ip/dns/static/add", "constructor returned no owned row ID"))?,
        );
    }
    let mut static_rows = Vec::new();
    let mut dns_rows = Vec::new();
    for client in clients {
        static_rows.push(read::<DnsStaticEntry>(client, "/ip/dns/static/print", version, report).await?);
        dns_rows.push(read::<Dns>(client, "/ip/dns/print", version, report).await?);
    }
    resolve(&clients[1], version).await?;
    resolve(&clients[0], version).await?;
    let before = read::<DnsCacheEntry>(&clients[0], "/ip/dns/cache/print", version, report).await?;
    if !populated(&before) {
        return Err(mismatch("/ip/dns/cache/print", "owned dynamic answers were not cached"));
    }
    let raw = call(&clients[0], "/ip/dns/cache/flush", &[]).await?;
    if !raw.rows.is_empty() || !raw.completion.is_empty() {
        return Err(mismatch("/ip/dns/cache/flush", "flush returned unexpected data"));
    }
    let after = read::<DnsCacheEntry>(&clients[0], "/ip/dns/cache/print", version, report).await?;
    if after
        .iter()
        .any(|row| RECORDS.iter().any(|(name, _)| row.name.as_deref() == Some(*name)))
    {
        return Err(mismatch("/ip/dns/cache/flush", "dynamic answers survived eviction"));
    }
    for (index, client) in clients.iter().enumerate() {
        if read::<DnsStaticEntry>(client, "/ip/dns/static/print", version, report).await? != static_rows[index]
            || !same_settings(
                &read::<Dns>(client, "/ip/dns/print", version, report).await?,
                &dns_rows[index],
            )
        {
            return Err(mismatch(
                "/ip/dns/cache/flush",
                "flush changed persistent DNS configuration",
            ));
        }
    }
    resolve(&clients[0], version).await?;
    if !populated(&read::<DnsCacheEntry>(&clients[0], "/ip/dns/cache/print", version, report).await?) {
        return Err(mismatch(
            "/ip/dns/cache/flush",
            "owned resolver did not recover after eviction",
        ));
    }
    commands.push(evidence::<DnsCacheEntry>(
        "/ip/dns/cache/flush",
        &raw.rows,
        CommandExercise::ProbedMutation { assertions: 8 },
        8,
    ));
    Ok(())
}

/// Require each actual dynamic answer, its type and a positive native TTL.
fn populated(rows: &[DnsCacheEntry]) -> bool {
    RECORDS.iter().all(|(name, address)| {
        rows.iter().any(|row| {
            row.name.as_deref() == Some(*name)
                && row.data.as_deref() == Some(*address)
                && row.record_type.as_deref() == Some("A")
                && row.static_entry == Some(false)
                && row.ttl.as_ref().is_some_and(|ttl| !ttl.as_duration().is_zero())
        })
    })
}

/// Completion scalars must match both independently seeded native server answers.
async fn resolve(client: &Client, version: &str) -> Result<()> {
    for (name, address) in RECORDS {
        // Native v6 rejects the type argument, despite the borrowed console grammar.
        let mut attributes = vec![("domain-name", Some(name))];
        if !version.starts_with("6.") {
            attributes.push(("type", Some("ipv4")));
        }
        // Native DNS activation can lag the positively read static record. Retry only
        // the specific missing-answer trap; transport and permission failures remain terminal.
        let duration = Duration::from_secs(10);
        let mut last_trap = None;
        let result = timeout(duration, async {
            loop {
                match call(client, "/resolve", &attributes).await {
                    Err(error)
                        if matches!(&error, Error::Client(ClientError::Trap { message, .. })
                        if message == "failure: dns name does not exist") =>
                    {
                        last_trap = Some(error);
                        sleep(Duration::from_millis(200)).await;
                    }
                    result => break result,
                }
            }
        })
        .await;
        let raw = match result {
            Ok(result) => result?,
            Err(_) => {
                return Err(last_trap.unwrap_or_else(|| Error::CommandTimeout {
                    command: "/resolve".into(),
                    duration,
                }));
            }
        };
        if !raw.rows.is_empty() || raw.completion.get("ret").map(String::as_str) != Some(address) {
            return Err(mismatch("/resolve", "remote answer differs from the owned DNS record"));
        }
    }
    Ok(())
}

/// Every finite exchange is bounded and preserves its exact command.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<RawCallResult> {
    let deadline = Duration::from_secs(15);
    timeout(deadline, client.call_with_completion(command, attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.into(),
            duration: deadline,
        })?
        .map_err(Error::Client)
}

/// Preserve sanitized response captures and strict typed row evidence.
async fn read<T: DeserializeOwned>(
    client: &Client,
    command: &str,
    version: &str,
    report: &mut SchemaAuditReport,
) -> Result<Vec<T>> {
    let raw = call(client, command, &[]).await?;
    record::<T>(report, version, command, &raw.rows)
}

/// Native and cleanup failures remain independently visible.
fn failed(version: &str, report: &mut SchemaAuditReport, error: &Error) {
    report.target_failures.push(SchemaTargetFailure {
        router_os_version: version.into(),
        router: "peer-client/peer-server".into(),
        message: error.to_string(),
    });
}

/// Never include DNS answer values in assertion diagnostics.
fn mismatch(command: &str, message: &str) -> Error {
    Error::StateMismatch {
        command: command.into(),
        message: message.into(),
    }
}

/// Cache occupancy is runtime data; all persistent resolver fields must remain intact.
fn same_settings(before: &[Dns], after: &[Dns]) -> bool {
    let without_occupancy = |rows: &[Dns]| {
        rows.iter()
            .cloned()
            .map(|mut row| {
                row.cache_used = None;
                row
            })
            .collect::<Vec<_>>()
    };
    before.len() == 1 && after.len() == 1 && without_occupancy(before) == without_occupancy(after)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eviction_requires_distinct_dynamic_answers_with_live_ttls() {
        let mut rows = RECORDS
            .iter()
            .map(|(name, address)| DnsCacheEntry {
                name: Some((*name).into()),
                data: Some((*address).into()),
                record_type: Some("A".into()),
                static_entry: Some(false),
                ttl: Some("1m".parse().unwrap()),
                ..DnsCacheEntry::default()
            })
            .collect::<Vec<_>>();
        assert!(populated(&rows));
        assert!(!populated(&rows[..1]));
        rows[1].static_entry = Some(true);
        assert!(!populated(&rows));
        rows[1].static_entry = Some(false);
        rows[1].ttl = Some("0s".parse().unwrap());
        assert!(!populated(&rows));
    }
}
