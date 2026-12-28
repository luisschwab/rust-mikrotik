// SPDX-License-Identifier: MIT OR Apache-2.0

//! Disks, files and boot partitions.

use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use super::EndpointSnapshot;
use crate::api::service::Disk;
use crate::api::service::DiskSettings;
use crate::api::service::File;
use crate::api::service::Partition;

/// Endpoint snapshots collected from the `/disk` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskSnapshot {
    /// `/disk/print` rows.
    pub disks: EndpointSnapshot<Vec<Disk>>,
    /// `/disk/settings/print` rows.
    pub disk_settings: EndpointSnapshot<Vec<DiskSettings>>,
}

/// Endpoint snapshots collected from the `/file` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FileSnapshot {
    /// `/file/print` rows.
    pub files: EndpointSnapshot<Vec<File>>,
}

/// Endpoint snapshots collected from the `/partitions` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PartitionsSnapshot {
    /// `/partitions/print` rows.
    pub partitions: EndpointSnapshot<Vec<Partition>>,
}
