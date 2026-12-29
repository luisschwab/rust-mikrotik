// SPDX-License-Identifier: MIT OR Apache-2.0

//! Focused local CHR checks on disposable overlays, independent of the catalog-wide stress suite.

use core::num::NonZeroUsize;
use std::path::Path;

use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::MikrotikDConfig;
use mikrotik_qemu_runner::RouterOsVersion;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_qemu_runner::audit::audit_binary_files;
use mikrotik_qemu_runner::audit::audit_log_buffers;
use mikrotik_types::api::service::DiskTestPattern;

use super::SchemaAuditReport;
use super::inventory::CommandExercise;
use super::lifecycle;
use super::menu_batch::MenuBatchOptions;
use super::menu_batch::MenuFamily;
use super::menu_batch::audit_menu_batch_schema;
use super::owned_regressions::audit_owned_regression_schema;
use super::peers::audit_peer_batch_schema;
use super::storage::OwnedStorageAuditOptions;
use super::storage::OwnedStorageContract;
use super::storage::audit_owned_storage_schema;
use super::system_controls::audit_backup_schema;

fn scenario(file: &str) -> ScenarioConfig {
    ScenarioConfig::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../mikrotik-qemu-runner/scenarios")
            .join(file),
    )
    .unwrap()
}

fn assert_mutations(report: &SchemaAuditReport, expected: &[&str]) {
    assert!(report.target_failures.is_empty(), "{:?}", report.target_failures);
    assert!(report.decode_failures.is_empty(), "{:?}", report.decode_failures);

    for command in expected {
        let entry = report
            .inventories
            .iter()
            .flat_map(|inventory| &inventory.commands)
            .find(|entry| entry.command == *command)
            .unwrap_or_else(|| panic!("missing {command}"));
        assert!(
            matches!(entry.exercise, CommandExercise::ProbedMutation { assertions: 1.. }),
            "{command}: {:?}",
            entry.exercise
        );
    }
}

#[tokio::test]
#[ignore = "Boots a disposable CHR and repeats file and logging fixtures"]
async fn temporary_files_and_memory_buffers_can_be_reused_after_cleanup() {
    let config = MikrotikDConfig::new("fixture-reuse").with_version(RouterOsVersion::V7_24_5);
    let guest = MikrotikD::spawn(&config).await.unwrap();
    for _ in 0..2 {
        let files = Box::pin(audit_binary_files(&guest)).await.unwrap();
        assert!(files.file_fields.contains("name"));
        assert!(files.chunk_fields.contains("data"));
        let logs = Box::pin(audit_log_buffers(&guest)).await.unwrap();
        assert!(logs.action_fields.contains("target"));
        assert!(logs.log_fields.contains("message"));
    }
}

#[tokio::test]
#[ignore = "Boots a disposable CHR and formats runner-created scratch disks"]
async fn storage_format_preserves_the_second_blank_disk() {
    let config = scenario("owned-storage.toml");
    let options = OwnedStorageAuditOptions::new(OwnedStorageContract::All, DiskTestPattern::Sequential);
    let report = Box::pin(audit_owned_storage_schema(&config, options)).await.unwrap();
    assert_mutations(&report, &["/disk/format"]);
}

#[tokio::test]
#[ignore = "Boots a disposable CHR and restores an encrypted backup"]
async fn backup_load_restores_saved_configuration_after_reboot() {
    let config = ScenarioConfig::new("backup")
        .with_device(&MikrotikDConfig::new("backup").with_version(RouterOsVersion::V7_24_5));
    let report = Box::pin(audit_backup_schema(&config)).await.unwrap();
    assert_mutations(&report, &["/system/backup/save", "/system/backup/load"]);
}

#[tokio::test]
#[ignore = "Reboots, resets and shuts down a disposable CHR"]
async fn lifecycle_requires_persistence_reset_and_process_exit() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../mikrotik-qemu-runner/scenarios/one-router.toml");
    let report = Box::pin(lifecycle::audit_scenario(&path)).await.unwrap();
    assert_mutations(
        &report,
        &["/system/reboot", "/system/reset-configuration", "/system/shutdown"],
    );
}

#[tokio::test]
#[ignore = "Runs the shared software fixtures on one disposable CHR"]
async fn shared_guest_retains_file_script_and_settings_evidence() {
    let config = scenario("coverage-owned.toml");
    let report = Box::pin(audit_owned_regression_schema(&config)).await.unwrap();
    assert_mutations(
        &report,
        &[
            "/file/set",
            "/file/remove",
            "/system/script/environment/set",
            "/snmp/set",
            "/tool/graphing/set",
        ],
    );
    assert!(
        report
            .observations
            .iter()
            .any(|row| row.command == "/file/read" && row.observed_fields.contains("data"))
    );
}

#[tokio::test]
#[ignore = "Runs consecutive fixtures on two linked CHRs and checks baseline restoration"]
async fn shared_peers_reach_diagnostics_after_dhcp_pppoe_and_dns_cleanup() {
    let config = scenario("throughput-peers.toml");
    let report = Box::pin(audit_peer_batch_schema(&config)).await.unwrap();
    assert_mutations(
        &report,
        &[
            "/ip/dhcp-client/renew",
            "/ip/dhcp-client/release",
            "/ppp/active/remove",
            "/ip/dns/cache/flush",
        ],
    );
    assert!(
        report
            .inventories
            .iter()
            .flat_map(|i| &i.commands)
            .any(|e| e.command == "/ping" && e.assertions > 0)
    );
}

#[tokio::test]
#[ignore = "Exercises concurrent row operations and dependency cleanup on a disposable CHR"]
async fn independent_menu_families_complete_without_cross_fixture_failures() {
    let config = scenario("menu-batch.toml");
    let families = [
        MenuFamily::InterfaceList,
        MenuFamily::IpPool,
        MenuFamily::Bridge,
        MenuFamily::Vlan,
        MenuFamily::AddressList,
        MenuFamily::Filter,
        MenuFamily::Dns,
        MenuFamily::Scheduler,
        MenuFamily::PppProfile,
        MenuFamily::PppSecret,
        MenuFamily::OspfInstance,
        MenuFamily::OspfArea,
        MenuFamily::OspfRange,
        MenuFamily::KidControlDevice,
        MenuFamily::GraphingQueue,
        MenuFamily::RoutingRule,
        MenuFamily::DhcpLease,
    ];
    let options = MenuBatchOptions::new(NonZeroUsize::new(2).unwrap()).with_families(families);
    let batch = Box::pin(audit_menu_batch_schema(&config, None, &options))
        .await
        .unwrap();
    assert!(batch.report.is_clean(), "{}", batch.report.format_problems());
    assert_eq!(batch.statistics.families.len(), families.len());
    for stats in &batch.statistics.families {
        assert_eq!(stats.failed_commands, 0, "{:?}", stats.family);
        assert!(stats.verified_commands > 0, "{:?}", stats.family);
    }
    assert_mutations(
        &batch.report,
        &["/interface/list/remove", "/ip/pool/remove", "/routing/ospf/area/remove"],
    );
}
