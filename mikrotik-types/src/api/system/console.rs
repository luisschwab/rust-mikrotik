// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/console/print`, `/system/console/screen/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::serial::SerialPortReference;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/system/console/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemConsole {
    /// Console occupancy wire text, exposed by some populated v6 rows.
    /// Its nonempty scalar grammar remains subject to live session captures.
    pub used: Option<String>,

    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// `RouterOS` `channel` field.
    #[serde(rename = "channel", deserialize_with = "crate::optional_from_str")]
    pub channel: Option<u32>,
    /// `RouterOS` `default` field.
    #[serde(rename = "default", deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `free` field.
    #[serde(rename = "free", deserialize_with = "crate::optional_bool")]
    pub free: Option<bool>,
    /// `RouterOS` `port` field.
    #[serde(rename = "port", deserialize_with = "crate::optional_from_str")]
    pub port: Option<SerialPortReference>,
    /// `RouterOS` `term` field.
    #[serde(rename = "term")]
    pub term: Option<String>,
    /// `RouterOS` `vcno` field.
    #[serde(rename = "vcno", deserialize_with = "crate::optional_from_str")]
    pub vcno: Option<u32>,
}

/// Response row from `/system/console/screen/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SystemConsoleScreen {
    /// Time before an idle console screen blanks.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub blank_interval: Option<RouterOsDuration>,
    /// Number of terminal lines.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub line_count: Option<u16>,
}
