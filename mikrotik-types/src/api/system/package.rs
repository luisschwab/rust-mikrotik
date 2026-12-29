// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/system` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::PackageScheduledAction;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDateTime;
use crate::primitives::system::RouterOsDuration;
use crate::primitives::system::RouterOsVersion;

/// Response row from `/system/package/local-update/mirror/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemPackageLocalUpdateMirror {
    /// Software identifier supplied by the update mirror.
    #[serde(rename = "software-id")]
    pub software_id: Option<String>,
    /// Account used to access the package mirror.
    pub user: Option<String>,
    /// Mirror authentication password, excluded from snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,

    /// `RouterOS` `check-interval` field.
    #[serde(rename = "check-interval")]
    pub check_interval: Option<RouterOsDuration>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// `RouterOS` `primary-server` field.
    #[serde(rename = "primary-server")]
    pub primary_server: Option<String>,
    /// `RouterOS` `secondary-server` field.
    #[serde(rename = "secondary-server")]
    pub secondary_server: Option<String>,
}

/// Progress row returned by `/system/check-installation`.
///
/// `RouterOS` v6 returns section numbers and human-readable progress/status text.
/// A failed check can instead return a `RouterOS` trap; callers must retain that
/// command failure rather than replacing it with an empty progress list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallationCheckProgress {
    /// Sequence section identifying this progress reply.
    #[serde(rename = ".section", deserialize_with = "crate::optional_from_str")]
    pub section: Option<u32>,
    /// Progress or final diagnostic text, preserved verbatim for this release.
    pub status: Option<String>,
}

/// Response row from `/system/package/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Package {
    /// Pending action to apply at the next reboot, if one is scheduled.
    #[serde(deserialize_with = "PackageScheduledAction::deserialize_optional")]
    pub scheduled: Option<PackageScheduledAction>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this package.
    pub name: Option<String>,
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    /// `RouterOS` version associated with this entry.
    pub version: Option<RouterOsVersion>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Build timestamp reported by `RouterOS`.
    pub build_time: Option<RouterOsDateTime>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Package size.
    pub size: Option<u64>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    /// Whether this package is available for activation.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub available: Option<bool>,
    /// Legacy package bundle name.
    pub bundle: Option<String>,
}

/// Response row from `/system/package/update/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PackageUpdate {
    /// Status reported by `RouterOS`.
    pub status: Option<String>,
    /// Latest version reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub latest_version: Option<RouterOsVersion>,

    /// Update channel selected for package updates.
    pub channel: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Installed `RouterOS` version.
    pub installed_version: Option<RouterOsVersion>,
    /// Whether update-server certificates are verified.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub check_certificate: Option<bool>,
    /// IP protocol version used for update checks.
    pub ip_version: Option<String>,
    /// Package update operating mode.
    pub mode: Option<String>,
}

/// Response row from `/system/upgrade/mirror/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct UpgradeMirror {
    /// Upgrade mirror login identity, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub user: Option<SensitiveString>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interval between upgrade mirror checks.
    pub check_interval: Option<RouterOsDuration>,
    /// Primary upgrade mirror server.
    pub primary_server: Option<String>,
    /// Secondary upgrade mirror server.
    pub secondary_server: Option<String>,
    /// `RouterOS` software ID.
    pub software_id: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
}
