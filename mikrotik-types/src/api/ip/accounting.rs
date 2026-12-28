// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/accounting/print`, `/ip/accounting/uncounted/print`, `/ip/accounting/web-access/print`.

use serde::Deserialize;
use serde::Serialize;

use crate::primitives::ip::IpPrefix;

/// Response row from `/ip/accounting/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpAccounting {
    /// Whether local traffic enters accounting.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub account_local_traffic: Option<bool>,
    /// Whether IP accounting is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// Maximum uncounted record threshold.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub threshold: Option<u32>,
}

/// Response row from `/ip/accounting/uncounted/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpAccountingUncounted {
    /// Bytes not represented by accounting records.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
    /// Packets not represented by accounting records.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
}

/// Response row from `/ip/accounting/web-access/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpAccountingWebAccess {
    /// Whether accounting records are accessible over HTTP.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub accessible_via_web: Option<bool>,
    /// IPv4 clients allowed to fetch records.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpPrefix>,
}
