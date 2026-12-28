// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/tftp/settings/print`, `/ip/tftp/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;

/// Response row from `/ip/tftp/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpTftpSettings {
    /// Routing instance used by the TFTP server.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub vrf: Option<InterfaceName>,
    /// `RouterOS` `max-block-size` field.
    #[serde(rename = "max-block-size")]
    pub max_block_size: Option<String>,
}

/// Response row from `/ip/tftp/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TftpRule {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Client IP address ranges permitted by this rule.
    pub ip_addresses: Option<String>,
    /// Name of the file exposed through TFTP.
    pub real_filename: Option<String>,
    /// Requested file-name pattern.
    pub req_filename: Option<String>,
    /// Whether reads are permitted.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow: Option<bool>,
    /// Whether existing files can be overwritten.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_overwrite: Option<bool>,
    /// Whether file rollover is permitted.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_rollover: Option<bool>,
    /// Whether access is read-only.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub read_only: Option<bool>,
    /// Reading window value, whose finite syntax varies by release.
    pub reading_window_size: Option<String>,
    /// Number of matched requests.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hits: Option<u64>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment, when this release exposes it.
    pub comment: Option<String>,
}
