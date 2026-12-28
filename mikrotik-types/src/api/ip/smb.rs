// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/smb/users/print`, `/ip/smb/print`, `/ip/smb/shares/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;

/// Response row from `/ip/smb/users/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpSmbUsers {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `default` field.
    #[serde(rename = "default", deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `dynamic` field.
    #[serde(rename = "dynamic", deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `read-only` field.
    #[serde(rename = "read-only", deserialize_with = "crate::optional_bool")]
    pub read_only: Option<bool>,
    /// Comment configured on this SMB user.
    pub comment: Option<String>,
    /// SMB credential, intentionally omitted from serialized snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
}

/// Response row from `/ip/smb/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Smb {
    /// Comment configured on this smb.
    pub comment: Option<String>,
    /// SMB workgroup or domain name.
    pub domain: Option<String>,
    /// Interfaces assigned to the VRF.
    pub interfaces: Option<String>,
    /// Current SMB service status.
    pub status: Option<String>,
    /// SMB activation policy, including the `auto` mode.
    pub enabled: Option<String>,
    /// Whether unauthenticated SMB guest sessions are allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_guests: Option<bool>,
}

/// Response row from `/ip/smb/shares/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SmbShare {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this smb share.
    pub name: Option<String>,
    /// Filesystem directory exported by the SMB share.
    pub directory: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the entry is read-only.
    pub read_only: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether SMB clients must use encryption.
    pub require_encryption: Option<bool>,
    /// Comment configured on this SMB share.
    pub comment: Option<String>,
    /// Whether the SMB share is inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Maximum simultaneous sessions for this share.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_sessions: Option<u32>,
    /// SMB users allowed to access this share.
    #[serde(deserialize_with = "crate::comma_list")]
    pub valid_users: Vec<String>,
    /// SMB users explicitly denied access to this share.
    #[serde(deserialize_with = "crate::comma_list")]
    pub invalid_users: Vec<String>,
}
