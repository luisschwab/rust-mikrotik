// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/disk/settings/print`, `/disk/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::system::RouterOsByteSize;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/disk/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DiskSettings {
    /// Interface used for automatic media sharing.
    pub auto_media_interface: Option<String>,
    /// SMB user used for automatic disk sharing.
    pub auto_smb_user: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether automatic media sharing is enabled for disks.
    pub auto_media_sharing: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether automatic SMB sharing is enabled for disks.
    pub auto_smb_sharing: Option<bool>,
    /// Template used to construct default disk mount points.
    pub default_mount_point_template: Option<String>,
}

/// Response row from `/disk/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Disk {
    /// Remaining spare capacity reported as an integer percentage.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub available_spare: Option<u8>,
    /// Controller threshold for the available spare percentage.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub available_spare_threshold: Option<u8>,
    /// Accumulated time the `NVMe` controller was busy.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub controller_busy_time: Option<RouterOsDuration>,
    /// Critical temperature threshold in degrees Celsius.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub critical_temperature: Option<i16>,
    /// Accumulated time above the critical temperature threshold.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub critical_temperature_time: Option<RouterOsDuration>,
    /// Native controller health warning text; an empty value reports no warning.
    pub critical_warning: Option<String>,
    /// Bytes read by the host according to the controller health log.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub host_read_bytes: Option<u64>,
    /// Host read commands counted by the controller.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub host_read_cmds: Option<u64>,
    /// Bytes written by the host according to the controller health log.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub host_write_bytes: Option<u64>,
    /// Host write commands counted by the controller.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub host_write_cmds: Option<u64>,
    /// Controller estimate of endurance consumed; values may exceed 100.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub percentage_used: Option<u8>,
    /// Controller power cycles.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub power_cycles: Option<u64>,
    /// Accumulated controller power-on time.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub power_on_time: Option<RouterOsDuration>,
    /// Controller temperature in degrees Celsius.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub temperature: Option<i16>,
    /// Unrecovered data-integrity errors counted by the controller.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub unrecovered_integrity_errors: Option<u64>,
    /// Controller shutdowns without a clean shutdown notification.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub unsafe_shutdowns: Option<u64>,
    /// Warning temperature threshold in degrees Celsius.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub warning_temperature: Option<i16>,
    /// Accumulated time above the warning temperature threshold.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub warning_temperature_time: Option<RouterOsDuration>,
    /// Parent disk slot, including an explicitly empty root slot.
    pub parent: Option<String>,
    /// Operator comment on a configured software disk.
    pub comment: Option<String>,
    /// Maximum tmpfs memory allocation, returned as a byte count.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tmpfs_max_size: Option<RouterOsByteSize>,
    /// Available inodes in a mounted filesystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub free_inodes: Option<u64>,
    /// Total inodes in a mounted filesystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub total_inodes: Option<u64>,
    /// Acquired reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub acquired: Option<bool>,
    /// Active time reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub active_time: Option<RouterOsDuration>,
    /// Block device reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub block_device: Option<bool>,
    /// Compress reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub compress: Option<bool>,
    /// Discard bytes reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_bytes: Option<u64>,
    /// Discard merges reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_merges: Option<u64>,
    /// Discard ops reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_ops: Option<u64>,
    /// Discard time reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub discard_time: Option<RouterOsDuration>,
    /// Empty reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub empty: Option<bool>,
    /// Encrypted reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub encrypted: Option<bool>,
    /// Flush ops reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub flush_ops: Option<u64>,
    /// Flush time reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub flush_time: Option<RouterOsDuration>,
    /// Formatting reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub formatting: Option<bool>,
    /// Fs reported by the disk subsystem.
    pub fs: Option<String>,
    /// Fs label reported by the disk subsystem.
    pub fs_label: Option<String>,
    /// Fs uuid reported by the disk subsystem.
    pub fs_uuid: Option<String>,
    /// Fw version reported by the disk subsystem.
    pub fw_version: Option<String>,
    /// Guid partition table reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub guid_partition_table: Option<bool>,
    /// In flight ops reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub in_flight_ops: Option<u64>,
    /// Total completed I/O operations reported by block storage.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub io_ops: Option<u64>,
    /// Failed I/O operations reported by block storage.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub io_errors: Option<u64>,
    /// Native last-seen text, including the blank placeholder on attached `PCIe` media.
    pub last_seen: Option<String>,
    /// Interface reported by the disk subsystem.
    pub interface: Option<String>,
    /// Reported interface speed in bits per second.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface_speed: Option<u64>,
    /// Iscsi export reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub iscsi_export: Option<bool>,
    /// Media interface reported by the disk subsystem.
    pub media_interface: Option<String>,
    /// Media sharing reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub media_sharing: Option<bool>,
    /// Mount filesystem reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub mount_filesystem: Option<bool>,
    /// Mount point reported by the disk subsystem.
    pub mount_point: Option<String>,
    /// Mount read only reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub mount_read_only: Option<bool>,
    /// Mounted reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub mounted: Option<bool>,
    /// Nfs sharing reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub nfs_sharing: Option<bool>,
    /// Nvme tcp export reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub nvme_tcp_export: Option<bool>,
    /// Partition reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub partition: Option<bool>,
    /// Raid member reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub raid_member: Option<bool>,
    /// Raid member failed reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub raid_member_failed: Option<bool>,
    /// Read bytes reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_bytes: Option<u64>,
    /// Read merges reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_merges: Option<u64>,
    /// Read ops reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_ops: Option<u64>,
    /// Read ops per second reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_ops_per_second: Option<u64>,
    /// Read rate reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_rate: Option<u64>,
    /// Read time reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub read_time: Option<RouterOsDuration>,
    /// Sector size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub sector_size: Option<u64>,
    /// Self encrypted and locked reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub self_encrypted_and_locked: Option<bool>,
    /// Self encryption enabled reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub self_encryption_enabled: Option<bool>,
    /// Older v7 TCG Opal self-encryption activation flag.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub tcg_opal_self_encryption_enabled: Option<bool>,
    /// Older v7 TCG Opal self-encryption capability flag.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub tcg_opal_self_encryption_supported: Option<bool>,
    /// Self encryption supported reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub self_encryption_supported: Option<bool>,
    /// Serial reported by the disk subsystem.
    pub serial: Option<String>,
    /// Slot default reported by the disk subsystem.
    pub slot_default: Option<String>,
    /// Smb sharing reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub smb_sharing: Option<bool>,
    /// Swap reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub swap: Option<bool>,
    /// Swap enabled reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub swap_enabled: Option<bool>,
    /// Type reported by the disk subsystem.
    #[serde(rename = "type")]
    pub disk_type: Option<String>,
    /// Reported disk utilization.
    #[serde(rename = "use", deserialize_with = "crate::optional_from_str")]
    pub disk_use: Option<u64>,
    /// Wait time reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub wait_time: Option<RouterOsDuration>,
    /// Write bytes reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_bytes: Option<u64>,
    /// Write merges reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_merges: Option<u64>,
    /// Write ops reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_ops: Option<u64>,
    /// Write ops per second reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_ops_per_second: Option<u64>,
    /// Write rate reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_rate: Option<u64>,
    /// Write time reported by the disk subsystem.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub write_time: Option<RouterOsDuration>,
    /// Disk reported by `RouterOS`.
    pub disk: Option<String>,
    /// Label reported by `RouterOS`.
    pub label: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Disk or partition name.
    pub name: Option<String>,
    /// Disk slot or identifier.
    pub slot: Option<String>,
    /// Disk model.
    pub model: Option<String>,
    /// Filesystem type.
    pub file_system: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Disk size.
    pub size: Option<RouterOsByteSize>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Free disk space.
    pub free: Option<RouterOsByteSize>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this disk is disabled.
    pub disabled: Option<bool>,
}
