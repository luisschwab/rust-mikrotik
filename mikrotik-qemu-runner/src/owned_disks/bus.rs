// SPDX-License-Identifier: MIT OR Apache-2.0

//! Controller selection for newly created private guest media.

use serde::Deserialize;
use serde::Serialize;

/// Emulated controller used only for factory-created blank disks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OwnedDiskBus {
    /// One SATA controller with independently identified disk ports.
    Sata,
    /// One `NVMe` controller per disk, preserving distinct guest serials.
    Nvme,
}

/// Existing owned-media manifests retain their SATA layout.
pub const DEFAULT_OWNED_DISK_BUS: OwnedDiskBus = OwnedDiskBus::Sata;

impl Default for OwnedDiskBus {
    fn default() -> Self {
        DEFAULT_OWNED_DISK_BUS
    }
}
