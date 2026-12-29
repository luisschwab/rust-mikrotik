// SPDX-License-Identifier: MIT OR Apache-2.0

//! Filesystem controls over positively identified, newly created guest media.
mod aliases;
mod eject;
mod maintenance;
mod monitor;
mod options;
mod read_test;
mod trim;

use core::time::Duration;

use mikrotik_client::Client;
use mikrotik_common::row::Row;
use mikrotik_qemu_runner::MikrotikD;
use mikrotik_qemu_runner::MikrotikDConfig;
use mikrotik_qemu_runner::ScenarioConfig;
use mikrotik_types::api::service::Disk;
use mikrotik_types::api::service::DiskFormatProgress;
pub use options::OwnedStorageAuditOptions;
pub use options::OwnedStorageContract;
use tokio::time::timeout;

use super::SchemaAuditReport;
use super::SchemaTargetFailure;
use super::inventory::CommandCoverage;
use super::inventory::CommandExercise;
use super::inventory::CommandFailure;
use super::inventory::CommandFailureKind;
use super::inventory::CommandInventory;
use super::inventory::CommandOrigin;
use super::inventory::DiscoveryStatus;
use super::inventory::empty_coverage;
use super::inventory::failure;
use super::peers::evidence;
use super::peers::record;
use crate::Error;
use crate::Result;

/// Bound each storage call separately from guest startup.
const STORAGE_DEADLINE: Duration = Duration::from_secs(30);
/// Only runner-created blank media with this serial may be formatted.
const TARGET_SERIAL: &str = "audit-data-0";
/// Independent blank media proves that the selected operation preserves its peer.
const PEER_SERIAL: &str = "audit-data-1";

/// Factory geometry identifies legacy API rows that do not expose serial numbers.
struct Ownership {
    /// Native legacy rows identify the emulated SATA model instead of its serial.
    legacy: bool,
    /// Distinct factory capacities, in bytes, disambiguate both disposable disks.
    sizes: [u64; 2],
}
impl Ownership {
    /// Refuse ambiguous factory media before launching any guest.
    fn new(router: &MikrotikDConfig) -> Result<Self> {
        if router.owned_disks().len() != 2 || !router.bootstrap.is_empty() {
            return Err(failed(
                "/disk",
                "storage audit requires two fresh blank disks and no bootstrap",
            ));
        }
        let sizes = [
            u64::from(router.owned_disks()[0].size_mib()) * 1_048_576,
            u64::from(router.owned_disks()[1].size_mib()) * 1_048_576,
        ];
        if sizes[0] == sizes[1] {
            return Err(failed("/disk", "owned storage requires distinct factory capacities"));
        }
        Ok(Self {
            legacy: router.version.as_str().starts_with("6."),
            sizes,
        })
    }
}

/// Format fresh owned storage and validate typed filesystem and peer readback.
///
/// The manifest must contain one router, exactly two newly created disks with distinct capacities, no
/// bootstrap commands and no network links. No caller-supplied disk path is accepted.
///
/// # Errors
/// Returns configuration or guest-startup errors. Native operation, decoding,
/// ownership and postcondition failures remain in the returned report.
pub async fn audit_owned_storage_schema(
    config: &ScenarioConfig,
    options: OwnedStorageAuditOptions,
) -> Result<SchemaAuditReport> {
    if config.devices.len() != 1 || !config.links.is_empty() {
        return Err(failed("/disk", "storage audit requires one owned router and no links"));
    }
    let router = &config.devices[0];
    let ownership = Ownership::new(router)?;
    let guest = MikrotikD::spawn(router).await?;
    let client = guest.client().await?;
    let version = router.version.as_str();
    let mut report = SchemaAuditReport::default();
    let mut commands = Vec::new();
    if let Err(error) = collect(
        &client,
        version,
        &router.name,
        &ownership,
        options,
        &mut report,
        &mut commands,
    )
    .await
    {
        report.target_failures.push(SchemaTargetFailure {
            router_os_version: version.to_owned(),
            router: router.name.clone(),
            message: error.to_string(),
        });
    }
    report.inventories.push(CommandInventory {
        router: router.name.clone(),
        router_os_version: version.to_owned(),
        discovery: DiscoveryStatus::Unsupported,
        discovery_failures: Vec::new(),
        commands,
    });
    Ok(report)
}

/// Credit formatting only after a real blank-to-mounted filesystem transition.
async fn collect(
    client: &Client,
    version: &str,
    router: &str,
    ownership: &Ownership,
    options: OwnedStorageAuditOptions,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<()> {
    let before = read(client, version, ownership, report, commands).await?;
    let (target, peer) = owned_pair(&before, ownership)?;
    if filesystem(target, ownership).is_some_and(|fs| !matches!(fs, "" | "-" | "unknown"))
        || target.mounted == Some(true)
    {
        return Err(failed("/disk/format", "target is not positively blank"));
    }
    let id = target
        .id
        .as_ref()
        .ok_or_else(|| failed("/disk/print", "owned target has no row ID"))?
        .to_string();
    let command = if version.starts_with("6.") {
        "/disk/format-drive"
    } else {
        "/disk/format"
    };
    let operand = if version.starts_with("6.") { "number" } else { "numbers" };
    let expected_fs = if ownership.legacy { "ext3" } else { "ext4" };
    let progress = call(
        client,
        command,
        &[(operand, Some(&id)), ("file-system", Some(expected_fs))],
    )
    .await?;
    record::<DiskFormatProgress>(report, version, command, &progress)?;
    let after = read(client, version, ownership, report, commands).await?;
    let (formatted, preserved) = owned_pair(&after, ownership)?;
    if formatted.id != target.id || filesystem(formatted, ownership) != Some(expected_fs) {
        return Err(failed(
            command,
            "selected owned disk did not acquire the requested filesystem",
        ));
    }
    if !version.starts_with("6.") && formatted.mounted != Some(true) {
        return Err(failed(command, "formatted filesystem is not mounted"));
    }
    if !peer_preserved(peer, preserved) {
        return Err(failed(command, "independent owned disk changed"));
    }
    let mut entry =
        evidence::<DiskFormatProgress>(command, &progress, CommandExercise::ProbedMutation { assertions: 4 }, 4);
    entry
        .verified_arguments
        .extend([operand.to_owned(), "file-system".to_owned()]);
    commands.push(entry);
    collect_independent(client, version, router, ownership, options, report, commands).await;
    Ok(())
}

/// Execute each owned contract independently after the formatting precondition is established.
async fn collect_independent(
    client: &Client,
    version: &str,
    router: &str,
    ownership: &Ownership,
    options: OwnedStorageAuditOptions,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) {
    // Each contract rechecks ownership. An endpoint failure must not suppress independent probes.
    let mut results = Vec::new();
    if options.contract == OwnedStorageContract::All {
        results.extend([
            (
                "/disk/monitor-traffic",
                monitor::collect(client, version, ownership, report, commands).await,
            ),
            (
                "/disk/reset-counters",
                maintenance::collect(client, version, ownership, report, commands).await,
            ),
            (
                if ownership.legacy {
                    "/disk/format"
                } else {
                    "/disk/format-drive"
                },
                aliases::collect(client, version, ownership, report, commands).await,
            ),
        ]);
    } else if options.contract == OwnedStorageContract::Trim {
        results.push((
            "/disk/reset-counters",
            maintenance::collect(client, version, ownership, report, commands).await,
        ));
    }
    if matches!(options.contract, OwnedStorageContract::All | OwnedStorageContract::Trim) {
        results.push((
            "/disk/trim",
            trim::collect(client, version, ownership, report, commands).await,
        ));
    }
    if options.contract == OwnedStorageContract::All {
        results.push((
            "/disk/test",
            read_test::collect(client, version, ownership, options.pattern, report, commands).await,
        ));
    }
    if matches!(
        options.contract,
        OwnedStorageContract::All | OwnedStorageContract::EjectScan
    ) {
        results.push((
            if ownership.legacy {
                "/disk/eject"
            } else {
                "/disk/eject-drive"
            },
            aliases::collect_eject(client, version, ownership, report, commands).await,
        ));
        results.push((
            if ownership.legacy {
                "/disk/eject-drive"
            } else {
                "/disk/eject"
            },
            eject::collect(client, version, ownership, report, commands).await,
        ));
    }
    for (path, result) in results {
        if let Err(error) = result {
            retain_failure(report, commands, router, version, path, &error);
        }
    }
}

/// Preserve the exact failed endpoint and native error while unrelated owned contracts continue.
fn retain_failure(
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
    router: &str,
    version: &str,
    path: &str,
    error: &Error,
) {
    let failure = match error {
        Error::Client(error) => failure(error.command().unwrap_or(path), error),
        Error::CommandTimeout { command, .. } => CommandFailure {
            command: command.clone(),
            kind: CommandFailureKind::Timeout,
            message: error.to_string(),
        },
        Error::StateMismatch { command, .. } => CommandFailure {
            command: command.clone(),
            kind: CommandFailureKind::ValueMismatch,
            message: error.to_string(),
        },
        _ => CommandFailure {
            command: path.into(),
            kind: CommandFailureKind::ValueMismatch,
            message: error.to_string(),
        },
    };
    let mut entry = empty_coverage(failure.command.clone(), CommandOrigin::Fixture);
    entry.exercise = CommandExercise::Failed(failure);
    commands.push(entry);
    report.target_failures.push(SchemaTargetFailure {
        router_os_version: version.into(),
        router: router.into(),
        message: error.to_string(),
    });
}

/// Strict native inventory decoding also preserves response captures on failure.
async fn read(
    client: &Client,
    version: &str,
    ownership: &Ownership,
    report: &mut SchemaAuditReport,
    commands: &mut Vec<CommandCoverage>,
) -> Result<Vec<Disk>> {
    let raw = call(client, "/disk/print", &[]).await?;
    let rows = record::<Disk>(report, version, "/disk/print", &raw)?;
    owned_pair(&rows, ownership)?;
    let observation = evidence::<Disk>("/disk/print", &raw, CommandExercise::Read { rows: raw.len() }, 3);
    if let Some(existing) = commands.iter_mut().find(|entry| entry.command == "/disk/print") {
        existing.exercise = observation.exercise;
        existing.assertions += observation.assertions;
        existing.observed_fields.extend(observation.observed_fields);
        existing.unobserved_model_fields = existing
            .modeled_fields
            .difference(&existing.observed_fields)
            .cloned()
            .collect();
    } else {
        commands.push(observation);
    }
    Ok(rows)
}

/// Reject absent, duplicated or aliased ownership before destructive operations.
fn owned_pair<'a>(rows: &'a [Disk], ownership: &Ownership) -> Result<(&'a Disk, &'a Disk)> {
    if rows.len() != 2 {
        return Err(failed(
            "/disk/print",
            "fresh guest does not expose exactly two factory-owned media rows",
        ));
    }
    let select = |index, serial: &str| {
        let mut matching = rows.iter().filter(|row| {
            capacity_matches(row, ownership.sizes[index], ownership.legacy)
                && if ownership.legacy {
                    row.serial.is_none() && row.disk.as_deref() == Some("QEMU HARDDISK")
                } else {
                    row.serial.as_deref() == Some(serial)
                }
        });
        let row = matching
            .next()
            .ok_or_else(|| failed("/disk/print", "owned media identity is missing"))?;
        if matching.next().is_some() || row.id.is_none() {
            return Err(failed("/disk/print", "owned media is ambiguous or has no ID"));
        }
        Ok(row)
    };
    let target = select(0, TARGET_SERIAL)?;
    let peer = select(1, PEER_SERIAL)?;
    if target.id == peer.id {
        return Err(failed("/disk/print", "owned identities alias the same row ID"));
    }
    Ok((target, peer))
}

/// Native v6 reports ext3 partition capacity after subtracting its 512-byte first sector.
/// Blank media must still match the full factory capacity; other size drift is rejected.
fn capacity_matches(row: &Disk, factory_bytes: u64, legacy: bool) -> bool {
    row.size.is_some_and(|size| {
        size.bytes() == factory_bytes
            || legacy
                && row.disk_type.as_deref() == Some("ext3")
                && factory_bytes.checked_sub(512) == Some(size.bytes())
    })
}

/// Native legacy disk type is the filesystem; newer releases return a separate `fs` field.
fn filesystem<'a>(disk: &'a Disk, ownership: &Ownership) -> Option<&'a str> {
    if ownership.legacy {
        disk.disk_type.as_deref()
    } else {
        disk.fs.as_deref().or(disk.file_system.as_deref())
    }
}

/// Runtime I/O counters may advance; compare every persisted identity/filesystem property used here.
fn peer_preserved(before: &Disk, after: &Disk) -> bool {
    before.id == after.id
        && before.serial == after.serial
        && before.size == after.size
        && before.slot == after.slot
        && before.name == after.name
        && before.disabled == after.disabled
        && before.fs == after.fs
        && before.file_system == after.file_system
        && before.fs_label == after.fs_label
        && before.label == after.label
        && before.fs_uuid == after.fs_uuid
        && before.mounted == after.mounted
        && before.disk_type == after.disk_type
        && before.disk == after.disk
}

/// Bound native operations and retain their exact command on timeout.
async fn call(client: &Client, command: &str, attributes: &[(&str, Option<&str>)]) -> Result<Vec<Row>> {
    timeout(STORAGE_DEADLINE, client.call(command, attributes))
        .await
        .map_err(|_| Error::CommandTimeout {
            command: command.to_owned(),
            duration: STORAGE_DEADLINE,
        })?
        .map_err(Error::Client)
}

/// Public reports contain command context, never raw storage response values.
fn failed(command: &str, message: &str) -> Error {
    Error::StateMismatch {
        command: command.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use mikrotik_qemu_runner::OwnedDiskSize;
    use mikrotik_qemu_runner::RouterCommand;
    use mikrotik_qemu_runner::RouterOsVersion;
    use mikrotik_types::api::service::DiskTestPattern;

    use super::*;
    use crate::schema_audit::test_router::Exchange;
    use crate::schema_audit::test_router::Router;

    #[tokio::test]
    async fn format_selects_by_serial_and_capacity_and_rejects_peer_changes() {
        let router_config = MikrotikDConfig::new("test")
            .with_version(RouterOsVersion::V7_24_5)
            .with_owned_disks(vec![OwnedDiskSize::new(64).unwrap(), OwnedDiskSize::new(96).unwrap()]);
        let ownership = Ownership::new(&router_config).unwrap();
        let print = "/disk/print";
        let peer = [
            "!re",
            "=.id=*A",
            "=serial=audit-data-1",
            "=size=100663296",
            "=mounted=false",
        ];
        let blank = [
            "!re",
            "=.id=*B",
            "=serial=audit-data-0",
            "=size=67108864",
            "=mounted=false",
        ];
        let mounted = [
            "!re",
            "=.id=*B",
            "=serial=audit-data-0",
            "=size=67108864",
            "=mounted=true",
            "=fs=ext4",
        ];
        for already_mounted in [false, true] {
            let mut script = vec![Exchange::reply(
                print,
                &[&peer, if already_mounted { &mounted[..] } else { &blank[..] }],
            )];
            if !already_mounted {
                script.extend([
                    Exchange::reply("/disk/format", &[&["!re", "=formatted=100"]]),
                    Exchange::reply(
                        print,
                        &[
                            &mounted,
                            &[
                                "!re",
                                "=.id=*A",
                                "=serial=audit-data-1",
                                "=size=100663296",
                                "=mounted=true",
                            ],
                        ],
                    ),
                ]);
            }
            let router = Router::start(script).await;
            let mut commands = Vec::new();
            let error = Box::pin(collect(
                &router.client().await,
                "7.24.5",
                "test",
                &ownership,
                OwnedStorageAuditOptions::new(OwnedStorageContract::All, DiskTestPattern::Sequential),
                &mut SchemaAuditReport::default(),
                &mut commands,
            ))
            .await
            .unwrap_err();
            let expected = if already_mounted {
                "not positively blank"
            } else {
                "independent owned disk changed"
            };
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].command, print);
            let requests = router.requests().await;
            if already_mounted {
                assert_eq!(requests.len(), 1);
            } else {
                assert!(requests[1].contains(&"=numbers=*B".into()));
                assert!(requests[1].contains(&"=file-system=ext4".into()));
            }
        }
    }

    #[test]
    fn ambiguous_disk_configurations_are_refused_before_boot() {
        let size = OwnedDiskSize::new(64).unwrap();
        let config = MikrotikDConfig::new("test");
        assert!(Ownership::new(&config).is_err());
        assert!(Ownership::new(&config.clone().with_owned_disks(vec![size, size])).is_err());
        let configured = config
            .with_owned_disks(vec![size, OwnedDiskSize::new(96).unwrap()])
            .with_bootstrap(RouterCommand::new("/system/identity/print"));
        assert!(Ownership::new(&configured).is_err());
    }

    #[test]
    fn downstream_scan_failure_retains_its_exact_command() {
        let mut report = SchemaAuditReport::default();
        let mut commands = Vec::new();
        retain_failure(
            &mut report,
            &mut commands,
            "owned-storage",
            "7.24.5",
            "/disk/eject",
            &failed("/disk/scan", "owned filesystem did not return"),
        );
        assert_eq!(commands[0].command, "/disk/scan");
        assert!(matches!(
            &commands[0].exercise,
            CommandExercise::Failed(failure) if failure.command == "/disk/scan"
                && failure.kind == CommandFailureKind::ValueMismatch
        ));
        assert!(report.target_failures[0].message.starts_with("/disk/scan:"));
    }

    pub(super) fn native_rows() -> Vec<Disk> {
        let raw: Vec<Row> =
            serde_json::from_str(include_str!("../../../tests/fixtures/chr-owned-storage-state.json")).unwrap();
        Client::decode_rows("/disk/print", &raw).unwrap()
    }

    #[test]
    fn native_storage_requires_distinct_serials_ids_and_positive_capacities() {
        let mut rows = native_rows();
        rows[1].size = Some("100663296".parse().unwrap());
        let ownership = Ownership {
            legacy: false,
            sizes: [67_108_864, 100_663_296],
        };
        assert!(owned_pair(&rows, &ownership).is_ok());
        assert!(owned_pair(&[], &ownership).is_err());
        assert!(owned_pair(&rows[..1], &ownership).is_err());
        let mut duplicate = rows.clone();
        duplicate.push(rows[0].clone());
        assert!(owned_pair(&duplicate, &ownership).is_err());
        let mut aliased = rows.clone();
        aliased[1].id = aliased[0].id.clone();
        assert!(owned_pair(&aliased, &ownership).is_err());
        let mut missing = rows.clone();
        missing[0].size = None;
        assert!(owned_pair(&missing, &ownership).is_err());
        missing[0].size = Some("0".parse().unwrap());
        assert!(owned_pair(&missing, &ownership).is_err());
        missing[0] = rows[0].clone();
        missing[0].serial = Some("boot-storage".into());
        assert!(owned_pair(&missing, &ownership).is_err());
    }

    #[test]
    fn peer_preservation_checks_filesystem_state_and_allows_runtime_counter_changes() {
        let rows = native_rows();
        let peer = &rows[1];
        let mut changed = peer.clone();
        changed.io_ops = Some(999);
        assert!(peer_preserved(peer, &changed));
        changed.fs = Some("ext4".into());
        assert!(!peer_preserved(peer, &changed));
        changed = peer.clone();
        changed.mounted = Some(true);
        assert!(!peer_preserved(peer, &changed));
        changed = peer.clone();
        changed.serial = Some(TARGET_SERIAL.into());
        assert!(!peer_preserved(peer, &changed));
    }

    #[test]
    fn native_legacy_formatting_retains_identity_across_exact_partition_capacity_change() {
        let raw: Vec<Row> =
            serde_json::from_str(include_str!("../../../tests/fixtures/chr-owned-storage-v6-state.json")).unwrap();
        let rows: Vec<Disk> = Client::decode_rows("/disk/print", &raw).unwrap();
        let ownership = Ownership {
            legacy: true,
            sizes: [67_108_864, 100_663_296],
        };
        let (before, peer) = owned_pair(&rows[..2], &ownership).unwrap();
        let (after, preserved) = owned_pair(&rows[2..], &ownership).unwrap();
        assert_eq!(before.id, after.id);
        assert_eq!(filesystem(before, &ownership), Some("unknown"));
        assert_eq!(filesystem(after, &ownership), Some("ext3"));
        assert!(peer_preserved(peer, preserved));
        assert_eq!(after.size.unwrap().bytes(), ownership.sizes[0] - 512);
        let mut wrong_size = rows[2..].to_vec();
        wrong_size[0].size = Some("67107840".parse().unwrap());
        assert!(owned_pair(&wrong_size, &ownership).is_err());
        let mut blank = rows[..2].to_vec();
        blank[0].size = after.size;
        assert!(owned_pair(&blank, &ownership).is_err());
        let mut wrong_model = rows[..2].to_vec();
        wrong_model[0].disk = Some("boot device".into());
        assert!(owned_pair(&wrong_model, &ownership).is_err());
    }
}
