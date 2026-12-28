// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wifi/radio/settings/print`.

use serde::Deserialize;
use serde::Serialize;

/// Response row from `/interface/wifi/radio/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceWifiRadioSettings {}
