// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dns/adlist/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ip/dns/adlist/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DnsAdlist {
    /// Local file supplying the address list.
    pub file: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// URL used to retrieve address-list entries.
    pub url: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Number of DNS names in this list.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name_count: Option<u64>,
    /// Number of matches against this list.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub match_count: Option<u64>,
    /// Whether the list is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
