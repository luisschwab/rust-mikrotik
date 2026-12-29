// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/logging/print`, `/system/logging/action/print`, `/log/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/system/logging/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct LoggingRule {
    /// Optional regular expression used to match the logged message.
    pub regex: Option<String>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Action configured for this row.
    pub action: Option<String>,
    /// Logging topics or topic filters.
    pub topics: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    /// Whether this logging rule is managed internally by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub managed: Option<bool>,
    /// Prefix prepended to messages matched by this rule.
    pub prefix: Option<String>,
}

/// Response row from `/system/logging/action/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct LoggingAction {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this logging action.
    pub name: Option<String>,
    /// Logging target backend.
    pub target: Option<String>,
    /// Base filename used for disk logging.
    pub disk_file_name: Option<String>,
    /// Remote syslog target address.
    pub remote: Option<String>,
    /// Syslog facility used by the logging action.
    pub syslog_facility: Option<String>,
    /// Syslog severity used by the logging action.
    pub syslog_severity: Option<String>,
    /// Timestamp format used for syslog messages.
    pub syslog_time_format: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of rotated log files kept on disk.
    pub disk_file_count: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of log lines kept per disk log file.
    pub disk_lines_per_file: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Number of log lines retained in memory.
    pub memory_lines: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub remote_port: Option<u16>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether BSD syslog format is used.
    pub bsd_syslog: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether disk logging stops when storage is full.
    pub disk_stop_on_full: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether memory logging stops when the buffer is full.
    pub memory_stop_on_full: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether the logging action persists messages across reboot.
    pub remember: Option<bool>,
    /// Whether this logging action is managed internally by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub managed: Option<bool>,
    /// Format used for messages sent to a remote logger.
    pub remote_log_format: Option<String>,
    /// Transport protocol used for remote logging.
    pub remote_protocol: Option<String>,
    /// Source address used for remote logging.
    pub src_address: Option<String>,
    /// VRF used to reach the remote logger.
    pub vrf: Option<String>,
}

/// Response row from `/log/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct LogEntry {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Log message text.
    #[serde(deserialize_with = "crate::api::optional_display_text")]
    pub message: Option<String>,
    /// Time value associated with this entry.
    pub time: Option<String>,
    #[serde(deserialize_with = "crate::comma_list")]
    /// Logging topics or topic filters.
    pub topics: Vec<String>,
    /// Additional structured information attached to the log entry.
    pub extra_info: Option<String>,
}
