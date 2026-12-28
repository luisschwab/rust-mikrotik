// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/netwatch/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/tool/netwatch/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Netwatch {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Probe name on releases that provide one.
    pub name: Option<String>,
    /// Host or URL being monitored.
    pub host: Option<String>,
    /// Probe type.
    #[serde(rename = "type")]
    pub probe_type: Option<String>,
    /// Probe interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interval: Option<RouterOsDuration>,
    /// Reported probe status.
    pub status: Option<String>,
    /// Time at which the current status began on older releases.
    pub since: Option<String>,
    /// Probe timeout on older releases.
    pub timeout: Option<String>,
    /// Whether the probe is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Script run when the probe succeeds.
    #[serde(skip_serializing)]
    pub up_script: Option<SensitiveString>,
    /// Script run when the probe fails.
    #[serde(skip_serializing)]
    pub down_script: Option<SensitiveString>,
    /// Script run after each probe on supported releases.
    #[serde(skip_serializing)]
    pub test_script: Option<SensitiveString>,
}
