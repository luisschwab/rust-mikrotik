// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/tool/traffic-monitor/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;

/// Response row from `/tool/traffic-monitor/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TrafficMonitor {
    /// Whether the selected interface makes the monitor inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Monitor name.
    pub name: Option<String>,
    /// Monitored interface.
    pub interface: Option<String>,
    /// Script or command run on trigger.
    #[serde(skip_serializing)]
    pub on_event: Option<SensitiveString>,
    /// Traffic threshold as rendered by `RouterOS`.
    pub threshold: Option<String>,
    /// Traffic direction or statistic.
    pub traffic: Option<String>,
    /// Trigger comparison.
    pub trigger: Option<String>,
    /// Whether the monitor is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
