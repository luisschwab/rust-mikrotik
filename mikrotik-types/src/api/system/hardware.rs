// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/system/hardware/print`.

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/system/hardware/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SystemHardware {
    /// Whether the guest exposes multiple CPUs.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub multi_cpu: Option<bool>,
}
