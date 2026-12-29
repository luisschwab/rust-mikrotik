// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/dns/forwarders/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ip/dns/forwarders/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct DnsForwarder {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Forwarder name.
    pub name: Option<String>,
    /// DNS servers used by this forwarder.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub dns_servers: Vec<IpAddr>,
    /// DNS-over-HTTPS server URLs, when configured.
    #[serde(deserialize_with = "crate::comma_list")]
    pub doh_servers: Vec<String>,
    /// Whether to verify DNS-over-HTTPS server certificates.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub verify_doh_cert: Option<bool>,
    /// Whether the forwarder is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
