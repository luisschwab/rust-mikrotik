// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatible peer contracts with checked restoration before reusing a pair.

use core::time::Duration;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::io;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use tokio::time::Instant;
use tokio::time::sleep;
use tokio::time::timeout;

use super::dhcp;
use super::diagnostics;
use super::dns;
use super::pppoe;
use super::topology;
use crate::Error;
use crate::Result;
use crate::schema_audit::SchemaAuditReport;
use crate::schema_audit::SchemaTargetFailure;
use crate::schema_audit::execution::FixtureKind;
use crate::schema_audit::execution::MeasuredAudit;

/// Stable configuration fields exclude lease ages, counters, and protocol timers.
const TABLES: &[(&str, &str)] = &[
    (
        "/interface/pppoe-client",
        ".id,name,user,interface,disabled,add-default-route",
    ),
    (
        "/ip/dhcp-client",
        ".id,interface,disabled,add-default-route,use-peer-dns,use-peer-ntp",
    ),
    ("/interface/pppoe-server/server", ".id,interface,service-name,disabled"),
    ("/ppp/secret", ".id,name,service,profile,disabled"),
    (
        "/ip/dhcp-server/lease",
        ".id,address,mac-address,server,disabled,dynamic",
    ),
    ("/ip/dhcp-server", ".id,name,interface,address-pool,disabled"),
    ("/ip/dhcp-server/network", ".id,address,gateway,dns-server,domain"),
    ("/ip/pool", ".id,name,ranges"),
    ("/ip/dns/static", ".id,name,address,disabled,type"),
    ("/ip/dns", "servers,allow-remote-requests"),
    ("/ip/address", ".id,address,interface,disabled,dynamic"),
    ("/ip/firewall/address-list", ".id,list,address,dynamic"),
    ("/queue/simple", ".id,name,target,parent,disabled,dynamic"),
    ("/interface", ".id,name,type,disabled,dynamic"),
];
/// Bound each cleanup request and asynchronous protocol disappearance.
const DEADLINE: Duration = Duration::from_secs(15);

/// Run DHCP, `PPPoE`, DNS eviction, and diagnostics on one disposable pair with checked cleanup.
///
/// Every fixture begins with the same stable configuration baseline. Restoration
/// removes only rows introduced on this exclusively owned pair. A cleanup or
/// fixture failure stops reuse, preserves earlier evidence, and drops the pair.
/// Package changes, traffic generation, resets, and reboots remain isolated.
///
/// # Errors
/// Returns invalid topology, startup, baseline collection, or connection errors.
/// Later fixture and cleanup errors remain in the returned report.
pub async fn audit_peer_batch_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    audit_peer_batch_measured(config).await.map(|measured| measured.report)
}

/// Run the restored peer batch and retain separate phase durations.
///
/// # Errors
/// Returns initial topology, startup, connection, or baseline failures.
pub async fn audit_peer_batch_measured(config: &ScenarioConfig) -> Result<MeasuredAudit> {
    let version = topology::version(config)?;
    let boot = Instant::now();
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let boot_ms = boot.elapsed().as_secs_f64() * 1000.0;
    let setup = Instant::now();
    let mut clients = Vec::new();
    for name in ["peer-client", "peer-server"] {
        clients.push(
            scenario
                .device(name)
                .ok_or_else(|| failure("missing owned peer"))?
                .client()
                .await?,
        );
    }
    let mut baselines = Vec::new();
    for client in &clients {
        baselines.push(Baseline::read(client).await?);
    }
    tracing::info!(
        version,
        boot_ms = boot.elapsed().as_secs_f64() * 1000.0,
        "shared peer pair ready"
    );
    let setup_ms = setup.elapsed().as_secs_f64() * 1000.0;
    let mut probe_ms = 0.0;
    let mut cleanup_ms = 0.0;
    let mut report = SchemaAuditReport::default();
    'contracts: for &contract in FixtureKind::Peer.reuse_modes() {
        for (client, baseline) in clients.iter().zip(&baselines) {
            if let Err(error) = baseline.verify(client).await {
                record_failure(&mut report, version, contract, &error);
                break 'contracts;
            }
        }
        let started = Instant::now();
        let result = match contract {
            "dhcp" => Box::pin(dhcp::audit_guest(config, &scenario)).await,
            "pppoe" => Box::pin(pppoe::audit_guest(config, &scenario)).await,
            "dns" => Box::pin(dns::audit_guest(config, &scenario)).await,
            _ => Box::pin(diagnostics::audit_guest(config, &scenario)).await,
        };
        let mut clean = false;
        match result {
            Ok(evidence) => {
                clean = evidence.is_clean();
                report.merge(evidence);
            }
            Err(error) => record_failure(&mut report, version, contract, &error),
        }
        probe_ms += started.elapsed().as_secs_f64() * 1000.0;
        let cleanup = Instant::now();
        let mut restored = true;
        for (client, baseline) in clients.iter().zip(&baselines) {
            if let Err(error) = baseline.restore(client).await {
                restored = false;
                record_failure(&mut report, version, contract, &error);
            }
        }
        cleanup_ms += cleanup.elapsed().as_secs_f64() * 1000.0;
        tracing::info!(
            version,
            contract,
            elapsed_ms = started.elapsed().as_secs_f64() * 1000.0,
            restored,
            "shared peer contract finished"
        );
        if !clean || !restored {
            break;
        }
    }
    Ok(MeasuredAudit {
        resumed_evidence: SchemaAuditReport::default(),
        report,
        boot_ms,
        setup_ms,
        probe_ms,
        cleanup_ms,
    })
}

/// Baseline values stay in memory; only counts and command paths enter diagnostics.
struct Baseline {
    /// Stable projections used to detect changes to existing rows.
    tables: BTreeMap<&'static str, Vec<Row>>,
    /// Singleton changed by DHCP hostname configuration.
    identity: String,
}

impl Baseline {
    /// Capture all owned configuration projections before running a fixture.
    async fn read(client: &Client) -> Result<Self> {
        let mut tables = BTreeMap::new();
        for &(menu, projection) in TABLES {
            tables.insert(
                menu,
                call(client, &format!("{menu}/print"), &[(".proplist", Some(projection))]).await?,
            );
        }
        let identity = call(client, "/system/identity/print", &[(".proplist", Some("name"))])
            .await?
            .first()
            .and_then(|row| row.get("name"))
            .cloned()
            .ok_or_else(|| failure("/system/identity/print missing name"))?;
        Ok(Self { tables, identity })
    }

    /// Require the same stable rows and identity before another fixture starts.
    async fn verify(&self, client: &Client) -> Result<()> {
        let current = Self::read(client).await?;
        if self.identity != current.identity {
            return Err(failure("/system/identity/print: baseline changed"));
        }
        for &(menu, _) in TABLES {
            if sorted(&self.tables[menu]) != sorted(&current.tables[menu]) {
                return Err(failure(&format!("{menu}/print: configuration baseline changed")));
            }
        }
        Ok(())
    }

    /// Remove only introduced static rows and wait for dynamic owners to disappear.
    async fn restore(&self, client: &Client) -> Result<()> {
        for &(menu, projection) in TABLES {
            // Generic interfaces are removed by their owner; DNS is a singleton.
            // Both are verified here and restored by the responsible contract.
            if matches!(menu, "/interface" | "/ip/dns") {
                continue;
            }
            let current = call(client, &format!("{menu}/print"), &[(".proplist", Some(projection))]).await?;
            for id in introduced_ids(&self.tables[menu], &current)? {
                call(client, &format!("{menu}/remove"), &[("numbers", Some(&id))]).await?;
            }
        }
        call(client, "/system/identity/set", &[("name", Some(&self.identity))]).await?;
        let deadline = Instant::now() + DEADLINE;
        loop {
            match self.verify(client).await {
                Ok(()) => return Ok(()),
                Err(error) if Instant::now() >= deadline => return Err(error),
                Err(_) => sleep(Duration::from_millis(200)).await,
            }
        }
    }
}

/// Reject missing selectors and preserve every preexisting or dynamic row.
fn introduced_ids(before: &[Row], after: &[Row]) -> Result<Vec<String>> {
    let previous: BTreeSet<_> = before.iter().filter_map(|row| row.get(".id")).collect();
    after
        .iter()
        .filter(|row| !matches!(row.get("dynamic").map(String::as_str), Some("true" | "yes")))
        .map(|row| {
            row.get(".id")
                .ok_or_else(|| failure("cleanup print returned a row without .id"))
        })
        .filter_map(|id| match id {
            Ok(id) if previous.contains(id) => None,
            other => Some(other.cloned()),
        })
        .collect()
}

/// Compare inventories independently of API row ordering.
fn sorted(rows: &[Row]) -> Vec<&Row> {
    let mut rows: Vec<_> = rows.iter().collect();
    rows.sort();
    rows
}
/// Construct a value-free configuration assertion failure.
fn failure(message: &str) -> Error {
    Error::Io(io::Error::other(message))
}
/// Preserve fixture and cleanup failures alongside earlier successful contracts.
fn record_failure(report: &mut SchemaAuditReport, version: &str, contract: &str, error: &Error) {
    report.target_failures.push(SchemaTargetFailure {
        router_os_version: version.into(),
        router: "peer-client/peer-server".into(),
        message: format!("{contract}: {error}"),
    });
}
/// Bound raw cleanup calls and retain their exact API command.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    timeout(DEADLINE, client.call(command, attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.into(),
            duration: DEADLINE,
        })?
        .map_err(Error::Client)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cleanup_never_selects_existing_or_dynamic_rows() {
        let before = vec![Row::from([(".id".into(), "*1".into())])];
        let mut after = before.clone();
        after.extend([
            Row::from([(".id".into(), "*2".into())]),
            Row::from([(".id".into(), "*3".into()), ("dynamic".into(), "true".into())]),
        ]);
        assert_eq!(introduced_ids(&before, &after).unwrap(), vec!["*2"]);
        assert!(introduced_ids(&[], &[Row::new()]).is_err());
    }
}
