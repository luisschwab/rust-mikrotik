// SPDX-License-Identifier: MIT OR Apache-2.0

//! Strict throughput replies collected after both owned peer guests are ready.
mod batch;
mod bgp;
pub use batch::audit_peer_batch_measured;
pub use batch::audit_peer_batch_schema;
mod dhcp;
pub(super) mod dhcpv6;
mod diagnostics;
mod dns;
pub use dns::audit_dns_peer_schema;
mod ethernet;
pub use ethernet::audit_ethernet_counter_schema;
mod getters;
mod ipsec;
pub use ipsec::audit_ipsec_controls_schema;
pub use ipsec::audit_ipsec_metadata_schema;
pub use ipsec::audit_ipsec_peer_schema;
mod pppoe;
mod sessions;
mod sniffer;
mod topology;
mod traffic;
use core::any::type_name;
use core::num::NonZeroUsize;
use core::time::Duration;
use std::collections::BTreeSet;
use std::io;

pub use bgp::audit_bgp_peer_schema;
pub use dhcp::audit_dhcp_peer_schema;
pub use dhcpv6::audit_dhcpv6_peer_schema;
pub use diagnostics::audit_diagnostic_peer_schema;
use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::Scenario;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::api::tool::SpeedTestProgress;
use mikrotik_types::primitives::SpeedTestPhase;
use mikrotik_types::primitives::SpeedTestThroughputResult;
pub use pppoe::audit_pppoe_discovery_schema;
pub use pppoe::audit_pppoe_peer_schema;
use serde::de::DeserializeOwned;
pub use sniffer::audit_sniffer_peer_schema;
use tokio::time::sleep;
use tokio::time::timeout;
pub use traffic::audit_traffic_peer_schema;

use super::SchemaAuditReport;
use super::SchemaDecodeFailure;
use super::SchemaObservation;
use super::SchemaTargetFailure;
use super::inventory::CommandCoverage;
use super::inventory::CommandExercise;
use super::inventory::CommandInventory;
use super::inventory::CommandOrigin;
use super::inventory::DiscoveryStatus;
use super::inventory::empty_coverage;
use super::model_fields::declared_fields;
use crate::Error;
use crate::Result;

/// Bound API calls while preserving the exact command on timeout.
async fn call_with_deadline(
    deadline: Duration,
    client: &Client,
    command: &str,
    attributes: &[(&str, Option<&str>)],
) -> Result<Vec<Row>> {
    timeout(deadline, client.call(command, attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.to_owned(),
            duration: deadline,
        })?
        .map_err(Error::Client)
}

/// Count a control command only after its observed postconditions pass.
fn numbered_mutation(command: &str, assertions: usize) -> CommandCoverage {
    let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Fixture);
    entry.assertions = assertions;
    entry.exercise = CommandExercise::ProbedMutation { assertions };
    entry.verified_arguments.insert("numbers".to_owned());
    entry
}

/// Count only commands whose observable protocol postcondition passed.
fn single_mutation(command: &str) -> CommandCoverage {
    let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::ProbedMutation { assertions: 1 };
    entry.assertions = 1;
    entry
}

/// Preserve earlier readback fields and assertions when runtime fields appear later.
fn refresh(entries: &mut Vec<CommandCoverage>, fresh: CommandCoverage) {
    if let Some(old) = entries.iter_mut().find(|old| old.command == fresh.command) {
        old.observed_fields.extend(fresh.observed_fields);
        old.modeled_fields = fresh.modeled_fields;
        old.unobserved_model_fields = old.modeled_fields.difference(&old.observed_fields).cloned().collect();
        old.assertions += fresh.assertions;
    } else {
        entries.push(fresh);
    }
}

/// Bound collection beyond the five minimum-duration speed-test stages.
const SAMPLE_DURATION: Duration = Duration::from_secs(40);
/// Include connection setup and cancellation in the outer deadline.
const COMMAND_DEADLINE: Duration = Duration::from_secs(60);

/// Audit the bundled throughput-peer topology after both routers finish bootstrap.
///
/// The explicit configuration must contain `peer-client` and `peer-server`,
/// their owned Ethernet link, and a seeded `audit-bandwidth` server account.
/// The probe addresses only that server's fixture address, `192.0.2.2`.
/// Returned reports retain field names and typed validation, never credentials
/// or measurement values. Incomplete stages remain target failures.
///
/// # Errors
///
/// Returns configuration or guest startup errors. Command-local failures are
/// retained in the report without discarding earlier successful evidence.
pub async fn audit_throughput_peer_schema(config: &ScenarioConfig) -> Result<SchemaAuditReport> {
    let (version, password) = peer_configuration(config)?;
    let scenario = Box::pin(Scenario::spawn(config)).await?;
    let guest = scenario
        .device("peer-client")
        .ok_or_else(|| Error::Io(io::Error::other("missing owned peer client")))?;
    let client = guest.client().await?;
    let server = scenario
        .device("peer-server")
        .ok_or_else(|| Error::Io(io::Error::other("missing owned peer server")))?;
    let server_client = server.client().await?;
    let mut report = SchemaAuditReport::default();
    let mut commands = Vec::new();
    let mut server_commands = Vec::new();
    match collect(&client, version, password, &mut report, &mut commands).await {
        Ok(()) => {
            if let Err(error) = Box::pin(sessions::collect(
                &client,
                &server_client,
                version,
                password,
                &mut report,
                &mut commands,
                &mut server_commands,
            ))
            .await
            {
                report.target_failures.push(SchemaTargetFailure {
                    router_os_version: version.to_owned(),
                    router: server.name().to_owned(),
                    message: error.to_string(),
                });
            }
        }
        Err(error) => report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.to_owned(),
            router: guest.name().to_owned(),
            message: error.to_string(),
        }),
    }
    report.inventories.push(CommandInventory {
        router: guest.name().to_owned(),
        router_os_version: version.to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands,
    });
    report.inventories.push(CommandInventory {
        router: server.name().to_owned(),
        router_os_version: version.to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands: server_commands,
    });
    Ok(report)
}

/// Require explicit owned roles and read the fixture credential from TOML bootstrap.
fn peer_configuration(config: &ScenarioConfig) -> Result<(&str, &str)> {
    let invalid = || {
        Error::Io(io::Error::other(
            "throughput audit needs two linked peer-client/peer-server guests and the seeded audit-bandwidth account",
        ))
    };
    let version = topology::version(config)?;
    let server = config
        .devices
        .iter()
        .find(|guest| guest.name == "peer-server")
        .ok_or_else(invalid)?;
    let password = server
        .bootstrap
        .iter()
        .find(|step| {
            step.command == "/user/add"
                && step
                    .attributes
                    .iter()
                    .any(|attribute| attribute.key == "name" && attribute.value.as_deref() == Some("audit-bandwidth"))
        })
        .and_then(|step| step.attributes.iter().find(|attribute| attribute.key == "password"))
        .and_then(|attribute| attribute.value.as_deref())
        .ok_or_else(invalid)?;
    if password.is_empty() {
        return Err(invalid());
    }
    Ok((version, password))
}

/// Collect finite warmup replies and all speed-test stages on the owned virtual link.
async fn collect(
    client: &Client,
    version: &str,
    password: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    warmup(client, version, report, commands).await?;
    let command = "/tool/speed-test";
    let raw = timeout(
        COMMAND_DEADLINE,
        client.sample_stream(
            command,
            &[
                ("address", Some("192.0.2.2")),
                ("test-duration", Some("5s")),
                ("connection-count", Some("1")),
                ("user", Some("audit-bandwidth")),
                ("password", Some(password)),
            ],
            SAMPLE_DURATION,
            NonZeroUsize::new(100).ok_or_else(|| Error::Io(io::Error::other("invalid speed-test sample bound")))?,
        ),
    )
    .await
    .map_err(|_| Error::CommandTimeout {
        command: command.to_owned(),
        duration: COMMAND_DEADLINE,
    })??;
    let rows = record::<SpeedTestProgress>(report, version, command, &raw)?;
    if !completed_stages(&rows) {
        return Err(Error::Io(io::Error::other(
            "/tool/speed-test: owned peer did not complete all five stages with four measured rates",
        )));
    }
    commands.push(evidence::<SpeedTestProgress>(
        command,
        &raw,
        CommandExercise::Sampled { rows: raw.len() },
        5,
    ));
    Ok(())
}

/// Warm the owned IPv4 route before opening a transport connection.
async fn warmup(
    client: &Client,
    version: &str,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let ping = "/ping";
    let raw = timeout(Duration::from_secs(15), async {
        loop {
            let raw = client
                .call(
                    ping,
                    &[
                        ("address", Some("192.0.2.2")),
                        ("count", Some("3")),
                        ("interval", Some("100ms")),
                    ],
                )
                .await?;
            let rows = record::<PingResult>(report, version, ping, &raw)?;
            if rows.iter().any(|row| row.received.is_some_and(|received| received > 0)) {
                break Result::Ok(raw);
            }
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .map_err(|_| Error::CommandTimeout {
        command: ping.to_owned(),
        duration: Duration::from_secs(15),
    })??;
    commands.push(evidence::<PingResult>(
        ping,
        &raw,
        CommandExercise::Read { rows: raw.len() },
        1,
    ));
    Ok(())
}

/// Demand completed stages and actual measured results, rather than failure strings.
fn completed_stages(rows: &[SpeedTestProgress]) -> bool {
    let stages = [
        SpeedTestPhase::Ping,
        SpeedTestPhase::TcpDownload,
        SpeedTestPhase::TcpUpload,
        SpeedTestPhase::UdpDownload,
        SpeedTestPhase::UdpUpload,
    ];
    stages
        .iter()
        .all(|stage| rows.iter().any(|row| row.status.as_ref() == Some(stage)))
        && rows.last().is_some_and(|last| {
            last.status == Some(SpeedTestPhase::Done)
                && [
                    &last.tcp_download,
                    &last.tcp_upload,
                    &last.udp_download,
                    &last.udp_upload,
                ]
                .into_iter()
                .all(|result| matches!(result, Some(SpeedTestThroughputResult::Measured(_))))
        })
}

/// Strictly validate actual replies and retain only their field-name union.
pub(super) fn record<T: DeserializeOwned>(
    report: &mut SchemaAuditReport,
    version: &str,
    command: &str,
    raw: &[Row],
) -> Result<Vec<T>> {
    record_projected::<T>(report, version, command, raw, None)
}

/// Keep explicitly requested field subsets in replay metadata while using the same strict decoder.
pub(super) fn record_projected<T: DeserializeOwned>(
    report: &mut SchemaAuditReport,
    version: &str,
    command: &str,
    raw: &[Row],
    projection: Option<&BTreeSet<String>>,
) -> Result<Vec<T>> {
    if let Some(projection) = projection {
        super::replay::capture_projected::<T>(version, command, command, raw, projection).map_err(Error::Io)?;
    } else {
        super::replay::capture::<T>(version, command, command, raw).map_err(Error::Io)?;
    }

    let rows = Client::decode_rows::<T>(command, raw).map_err(|error| {
        if let ClientError::Decode(decode) = &error {
            report.decode_failures.push(SchemaDecodeFailure {
                router_os_version: version.to_owned(),
                command: decode.command().to_owned(),
                model: decode.model().to_owned(),
                row_index: decode.row_index(),
                message: decode.message().to_owned(),
            });
        }
        Error::Client(error)
    })?;
    let observation = SchemaObservation {
        router_os_version: version.to_owned(),
        command: command.to_owned(),
        model: type_name::<T>().to_owned(),
        observed_fields: raw.iter().flat_map(|row| row.keys().cloned()).collect(),
        ignored_fields: BTreeSet::new(),
        modeled_fields: declared_fields::<T>(),
    };
    report.merge(SchemaAuditReport {
        observations: vec![observation],
        ..SchemaAuditReport::default()
    });
    Ok(rows)
}

/// Build command evidence only after the corresponding typed postcondition passes.
pub(super) fn evidence<T: DeserializeOwned>(
    command: &str,
    raw: &[Row],
    exercise: CommandExercise,
    assertions: usize,
) -> CommandCoverage {
    let mut entry = empty_coverage(command.to_owned(), CommandOrigin::Fixture);
    entry.exercise = exercise;
    entry.assertions = assertions;
    entry.model = Some(type_name::<T>().to_owned());
    entry.modeled_fields = declared_fields::<T>();
    entry.observed_fields = raw.iter().flat_map(|row| row.keys().cloned()).collect();
    entry.unobserved_model_fields = entry
        .modeled_fields
        .difference(&entry.observed_fields)
        .cloned()
        .collect();
    entry
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use mikrotik_client::Error as ClientError;
    use mikrotik_qemu_runner::ROUTEROS_VERSIONS;

    use super::*;

    #[test]
    fn peer_template_is_owned_and_reusable_on_every_catalog_release() {
        let mut config = ScenarioConfig::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/throughput-peers.toml"),
        )
        .unwrap();
        for version in ROUTEROS_VERSIONS {
            for guest in &mut config.devices {
                guest.version = *version;
            }
            assert_eq!(peer_configuration(&config).unwrap().0, version.as_str());
        }
        config.links.clear();
        assert!(peer_configuration(&config).is_err());
        assert!(
            !peer_configuration(&config)
                .unwrap_err()
                .to_string()
                .contains("owned-bandwidth-fixture")
        );
    }

    #[test]
    fn speed_completion_requires_every_stage_and_measured_rates() {
        let measured = Some(SpeedTestThroughputResult::Measured(
            "1Mbps local-cpu-load:4%".parse().unwrap(),
        ));
        let mut rows = [
            SpeedTestPhase::Ping,
            SpeedTestPhase::TcpDownload,
            SpeedTestPhase::TcpUpload,
            SpeedTestPhase::UdpDownload,
            SpeedTestPhase::UdpUpload,
        ]
        .into_iter()
        .map(|stage| SpeedTestProgress {
            status: Some(stage),
            ..SpeedTestProgress::default()
        })
        .collect::<Vec<_>>();
        let complete = SpeedTestProgress {
            status: Some(SpeedTestPhase::Done),
            tcp_download: measured.clone(),
            tcp_upload: measured.clone(),
            udp_download: measured.clone(),
            udp_upload: measured,
            ..SpeedTestProgress::default()
        };
        assert!(!completed_stages(&rows));
        rows.push(complete.clone());
        assert!(completed_stages(&rows));
        rows.last_mut().unwrap().udp_upload = None;
        assert!(!completed_stages(&rows));
        rows.last_mut().unwrap().udp_upload = Some(SpeedTestThroughputResult::Failed(
            mikrotik_types::primitives::BandwidthTestStatus::AuthenticationFailed,
        ));
        assert!(!completed_stages(&rows));
        rows.pop();
        rows.remove(0);
        rows.push(complete);
        assert!(!completed_stages(&rows));
    }

    #[test]
    fn peer_recording_rejects_unknown_fields_before_claiming_evidence() {
        let mut report = SchemaAuditReport::default();
        let raw = [Row::from([
            ("status".to_owned(), "done".to_owned()),
            ("future-speed-field".to_owned(), "true".to_owned()),
        ])];
        assert!(matches!(
            record::<SpeedTestProgress>(&mut report, "7.24.5", "/tool/speed-test", &raw),
            Err(Error::Client(ClientError::Decode(_)))
        ));
        assert!(report.observations.is_empty());
        assert_eq!(report.decode_failures.len(), 1);
        assert_eq!(report.decode_failures[0].command, "/tool/speed-test");
    }

    #[test]
    fn repeated_warmup_replies_union_fields_in_one_observation() {
        let mut report = SchemaAuditReport::default();
        for field in ["sent", "received"] {
            let raw = [Row::from([(field.to_owned(), "1".to_owned())])];
            record::<PingResult>(&mut report, "6.49.22", "/ping", &raw).unwrap();
        }
        assert_eq!(report.observations.len(), 1);
        assert_eq!(
            report.observations[0].observed_fields,
            BTreeSet::from(["sent".to_owned(), "received".to_owned()])
        );
    }
}
