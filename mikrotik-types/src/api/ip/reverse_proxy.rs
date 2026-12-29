// SPDX-License-Identifier: MIT OR Apache-2.0

//! Reverse-proxy listener rows introduced in `RouterOS` 7.22.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// An `/ip/reverse-proxy/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ReverseProxy {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Local listener address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ip_address: Option<IpAddr>,
    /// Local listener port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// Server Name Indication pattern.
    pub sni: Option<String>,
    /// Certificate selection reported by `RouterOS`.
    pub certificate: Option<String>,
    /// Whether `RouterOS` created the row dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether this listener is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
