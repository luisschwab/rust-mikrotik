// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/settings/print`.

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/ipsec/settings/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecSettings {
    /// Whether `RADIUS` accounting is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub accounting: Option<bool>,
    /// Accounting update interval reported by `RouterOS`.
    pub interim_update: Option<RouterOsDuration>,
    /// Whether `XAuth` uses `RADIUS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub xauth_use_radius: Option<bool>,
    /// Threshold for a denial-of-service cookie challenge.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ddos_cookie_threshold: Option<u32>,
}
