// SPDX-License-Identifier: MIT OR Apache-2.0

//! `SOCKSify` proxy configuration rows.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// An `/ip/socksify/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Socksify {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rule name.
    pub name: Option<String>,
    /// Local listener port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// Remote SOCKS5 server address or host name.
    pub socks5_server: Option<String>,
    /// Remote SOCKS5 server port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub socks5_port: Option<u16>,
    /// Remote SOCKS5 account name.
    pub socks5_user: Option<String>,
    /// Remote SOCKS5 password, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub socks5_password: Option<SensitiveString>,
    /// Upstream connection timeout.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub connection_timeout: Option<RouterOsDuration>,
    /// Whether `RouterOS` created the row dynamically.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
