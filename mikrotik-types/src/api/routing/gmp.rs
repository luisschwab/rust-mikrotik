// SPDX-License-Identifier: MIT OR Apache-2.0

//! Group management protocol configuration rows.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// A `/routing/gmp/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingGmp {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface selectors in `RouterOS` wire syntax.
    pub interfaces: Option<String>,
    /// Multicast groups in `RouterOS` wire syntax.
    pub groups: Option<String>,
    /// Source addresses restricting multicast membership.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub sources: Vec<IpAddr>,
    /// Whether membership excludes the listed sources; some releases return an empty flag.
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_bool")]
    pub exclude: Option<bool>,
    /// Whether the entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment, when supported by the release.
    pub comment: Option<String>,
}
