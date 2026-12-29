// SPDX-License-Identifier: MIT OR Apache-2.0

//! Audit configured finite responses outside the print-command catalog.

use core::any::type_name;
use std::collections::BTreeSet;

use mikrotik_client::Client;
use mikrotik_client::Error as ClientError;
use mikrotik_client::Protocol;
use mikrotik_crawler::DEFAULT_COMMAND_TIMEOUT;
use mikrotik_crawler::DEFAULT_CONNECT_TIMEOUT;
use mikrotik_crawler::builder_from_target;
use mikrotik_qemu_runner::BootstrapResponseAudit;
use mikrotik_qemu_runner::MikrotikDConfig;
use mikrotik_types::api::events::RemovedRow;
use mikrotik_types::api::interface::Bridge;
use mikrotik_types::api::interface::Interface;
use mikrotik_types::api::interface::LegacyBgpVpls;
use mikrotik_types::api::interface::LegacyCiscoBgpVpls;
use mikrotik_types::api::interface::OvpnClientInterface;
use mikrotik_types::api::interface::PppoeClientInterface;
use mikrotik_types::api::interface::SerialPppClientInterface;
use mikrotik_types::api::interface::SerialPppServerInterface;
use mikrotik_types::api::interface::VplsInterface;
use mikrotik_types::api::interface::WifiInterface;
use mikrotik_types::api::ip::Dns;
use mikrotik_types::api::ip::FirewallRule;
use mikrotik_types::api::ip::IpProxy;
use mikrotik_types::api::ip::IpsecActivePeer;
use mikrotik_types::api::ip::IpsecInstalledSa;
use mikrotik_types::api::routing::RoutingIsisInterfaceTemplate;
use mikrotik_types::api::service::CapsManInterface;
use mikrotik_types::api::service::CertificateImportResult;
use mikrotik_types::api::service::CertificateRequestProgress;
use mikrotik_types::api::service::CertificateScepOtpGenerated;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::DiskFormatProgress;
use mikrotik_types::api::service::DiskScanResponse;
use mikrotik_types::api::service::DiskTestProgress;
use mikrotik_types::api::service::DiskTraffic;
use mikrotik_types::api::service::File;
use mikrotik_types::api::service::FileReadChunk;
use mikrotik_types::api::system::Identity;
use mikrotik_types::api::system::InstallationCheckProgress;
use mikrotik_types::api::system::Note;
use mikrotik_types::api::tool::BandwidthServer;
use mikrotik_types::api::tool::BandwidthTestProgress;
use mikrotik_types::api::tool::FetchProgress;
use mikrotik_types::api::tool::FloodPingStatistics;
use mikrotik_types::api::tool::PingResult;
use mikrotik_types::api::tool::PingSpeedStatistics;
use mikrotik_types::api::tool::TracerouteHop;
use mikrotik_types::api::tool::TrafficPacketTemplate;
use mikrotik_types::api::tool::TrafficRawPacketTemplate;
use mikrotik_types::target::DeviceTarget;
use serde::de::DeserializeOwned;
use tokio::time::timeout;

use super::SchemaAuditRecorder;
use super::SchemaAuditReport;
use super::SchemaCoverageFailure;
use super::SchemaCoverageFailureKind;
use super::SchemaObservation;
use super::SchemaTargetFailure;
use super::model_fields::declared_fields;

/// Replay bounded fixture responses before mutation probes can remove their state.
/// Bootstrap already checks the chosen values; this pass checks their response
/// model and records field names without retaining response values.
pub(super) async fn audit_fixture_reads(
    target: &DeviceTarget,
    config: &MikrotikDConfig,
    bootstrap_responses: &[BootstrapResponseAudit],
) -> SchemaAuditReport {
    let mut reads = config
        .bootstrap
        .iter()
        .filter(|step| matches!(step.command.as_str(), "/file/read" | "/system/check-installation"))
        .map(|step| (step.command.as_str(), step.attributes.as_slice()))
        .collect::<Vec<_>>();
    // Legacy CAPsMAN exposes the effective settings separately from the configured row.
    if config
        .bootstrap
        .iter()
        .any(|step| step.command == "/caps-man/interface/add")
    {
        reads.push(("/caps-man/actual-interface-configuration/print", &[]));
    }

    let version = config.version.as_str();
    let recorder = SchemaAuditRecorder::new(version);
    let mut report = bootstrap_report(version, bootstrap_responses);
    if reads.is_empty() {
        return report;
    }
    let client = match Client::connect(builder_from_target(target, Protocol::Api, DEFAULT_CONNECT_TIMEOUT)).await {
        Ok(client) => client,
        Err(error) => {
            report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.to_owned(),
                router: config.name.clone(),
                message: format!("finite fixture read connection failed: {error}"),
            });
            return report;
        }
    };
    for (command, arguments) in reads {
        let attributes = arguments
            .iter()
            .map(|attribute| (attribute.key.as_str(), attribute.value.as_deref()))
            .collect::<Vec<_>>();
        let result = timeout(DEFAULT_COMMAND_TIMEOUT, async {
            match command {
                "/caps-man/actual-interface-configuration/print" => {
                    record_read::<CapsManInterface>(&client, command, &attributes, &recorder).await
                }
                "/system/check-installation" => {
                    record_read::<InstallationCheckProgress>(&client, command, &attributes, &recorder).await
                }
                _ => record_read::<FileReadChunk>(&client, command, &attributes, &recorder).await,
            }
        })
        .await;
        match result {
            Ok(Ok(empty)) => {
                if empty {
                    report.coverage_failures.push(SchemaCoverageFailure {
                        router_os_version: version.to_owned(),
                        command: command.to_owned(),
                        kind: SchemaCoverageFailureKind::Empty,
                    });
                }
            }
            Ok(Err(error)) => {
                if let ClientError::Decode(error) = &error {
                    recorder.record_decode_failure(error);
                }
                report.target_failures.push(SchemaTargetFailure {
                    router_os_version: version.to_owned(),
                    router: config.name.clone(),
                    message: format!("{command} fixture read failed: {error}"),
                });
            }
            Err(_) => report.target_failures.push(SchemaTargetFailure {
                router_os_version: version.to_owned(),
                router: config.name.clone(),
                message: format!("{command} fixture read exceeded {DEFAULT_COMMAND_TIMEOUT:?}"),
            }),
        }
    }
    report.merge(recorder.report());
    report
}

/// Retain field names and decoding evidence without storing the reply's values.
async fn record_read<T: DeserializeOwned>(
    client: &Client,
    command: &str,
    attributes: &[(&str, Option<&str>)],
    recorder: &SchemaAuditRecorder,
) -> Result<bool, ClientError> {
    let rows = recorder.call::<T>(client, command, attributes).await?;
    recorder.record_command(command, &rows);
    Ok(rows.rows().is_empty())
}

/// Retain validated stateful response evidence without issuing the command again.
pub(super) fn bootstrap_report(version: &str, responses: &[BootstrapResponseAudit]) -> SchemaAuditReport {
    let mut report = SchemaAuditReport::default();
    for response in responses {
        let modeled_fields = match response.command() {
            "/interface/bridge/print" => declared_fields::<Bridge>(),
            "/ip/firewall/filter/print"
            | "/ip/firewall/mangle/print"
            | "/ip/firewall/nat/print"
            | "/ip/firewall/raw/print" => declared_fields::<FirewallRule>(),
            "/interface/listen" if response.model() == type_name::<RemovedRow>() => declared_fields::<RemovedRow>(),
            "/interface/listen" if response.model() == type_name::<Interface>() => declared_fields::<Interface>(),
            "/tool/traffic-generator/raw-packet-template/print" => declared_fields::<TrafficRawPacketTemplate>(),
            "/file/print" => declared_fields::<File>(),
            "/ip/ipsec/active-peers/print" => declared_fields::<IpsecActivePeer>(),
            "/ip/ipsec/installed-sa/print" => declared_fields::<IpsecInstalledSa>(),
            "/disk/scan" => declared_fields::<DiskScanResponse>(),
            "/disk/test" => declared_fields::<DiskTestProgress>(),
            "/disk/monitor-traffic" => declared_fields::<DiskTraffic>(),
            "/disk/print" => declared_fields::<Disk>(),
            "/disk/format" | "/disk/format-drive" => declared_fields::<DiskFormatProgress>(),
            "/tool/traffic-generator/packet-template/print" => declared_fields::<TrafficPacketTemplate>(),
            "/interface/ovpn-client/print" => declared_fields::<OvpnClientInterface>(),
            "/interface/ppp-client/print" => declared_fields::<SerialPppClientInterface>(),
            "/interface/ppp-server/print" => declared_fields::<SerialPppServerInterface>(),
            "/interface/wifi/print" => declared_fields::<WifiInterface>(),
            "/interface/pppoe-client/print" => declared_fields::<PppoeClientInterface>(),
            "/caps-man/interface/print" => declared_fields::<CapsManInterface>(),
            "/interface/vpls/print" => declared_fields::<VplsInterface>(),
            "/interface/vpls/bgp-vpls/print" => declared_fields::<LegacyBgpVpls>(),
            "/interface/vpls/cisco-bgp-vpls/print" => declared_fields::<LegacyCiscoBgpVpls>(),
            "/system/identity/print" => declared_fields::<Identity>(),
            "/system/note/print" => declared_fields::<Note>(),
            "/ip/dns/print" => declared_fields::<Dns>(),
            "/ip/proxy/print" => declared_fields::<IpProxy>(),
            "/certificate/import" => declared_fields::<CertificateImportResult>(),
            "/certificate/create-certificate-request" => declared_fields::<CertificateRequestProgress>(),
            "/certificate/scep-server/otp/generate" => declared_fields::<CertificateScepOtpGenerated>(),
            "/ping" | "/tool/ping" => declared_fields::<PingResult>(),
            "/tool/traceroute" => declared_fields::<TracerouteHop>(),
            "/tool/flood-ping" => declared_fields::<FloodPingStatistics>(),
            "/tool/bandwidth-server/print" => declared_fields::<BandwidthServer>(),
            "/routing/isis/interface-template/print" => declared_fields::<RoutingIsisInterfaceTemplate>(),
            "/tool/bandwidth-test" => declared_fields::<BandwidthTestProgress>(),
            "/tool/ping-speed" => declared_fields::<PingSpeedStatistics>(),
            "/tool/fetch" => declared_fields::<FetchProgress>(),
            _ => continue,
        };
        report.merge(SchemaAuditReport {
            observations: vec![SchemaObservation {
                router_os_version: version.to_owned(),
                command: response.command().to_owned(),
                model: response.model().to_owned(),
                observed_fields: response.observed_fields().clone(),
                ignored_fields: BTreeSet::new(),
                modeled_fields,
            }],
            ..SchemaAuditReport::default()
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use mikrotik_qemu_runner::RouterCommand;

    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn finite_reads_preserve_empty_and_invalid_rows_without_replaying_mutations() {
        let file = "/file/read";
        let check = "/system/check-installation";
        let caps = "/caps-man/actual-interface-configuration/print";
        let router = Router::start(vec![
            Exchange::reply(file, &[&["!re", "=data=private-fixture-content"]]),
            Exchange::reply(check, &[&["!re", "=.section=invalid"]]),
            Exchange::reply(caps, &[]),
        ])
        .await;
        let mut config = MikrotikDConfig::new("fixture");
        config.bootstrap = vec![
            RouterCommand::new("/caps-man/interface/add"),
            RouterCommand::new(file).with_attribute("file", "fixture.txt"),
            RouterCommand::new(check),
        ];
        let report = audit_fixture_reads(&router.target, &config, &[]).await;
        assert_eq!(router.requests().await[0], [file, "=file=fixture.txt"]);
        assert_eq!(report.target_failures.len(), 1);
        assert!(report.target_failures[0].message.contains(check));
        assert_eq!(report.decode_failures[0].command, check);
        assert_eq!(report.coverage_failures[0].command, caps);
        assert_eq!(report.coverage_failures[0].kind, SchemaCoverageFailureKind::Empty);
        assert!(
            report
                .observations
                .iter()
                .any(|o| o.command == file && o.observed_fields.contains("data"))
        );
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("private-fixture-content")
        );
    }
}
