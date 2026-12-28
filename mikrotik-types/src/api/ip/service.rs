// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/service/webserver/print`, `/ip/service/print`.

use alloc::string::String;
use alloc::vec::Vec;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::TlsVersion;
use crate::primitives::ip::IpPrefix;

/// Response row from `/ip/service/webserver/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpServiceWebserver {
    /// `RouterOS` `acme-plain` field.
    #[serde(rename = "acme-plain", deserialize_with = "crate::optional_bool")]
    pub acme_plain: Option<bool>,
    /// `RouterOS` `crl-plain` field.
    #[serde(rename = "crl-plain", deserialize_with = "crate::optional_bool")]
    pub crl_plain: Option<bool>,
    /// `RouterOS` `graphs-plain` field.
    #[serde(rename = "graphs-plain", deserialize_with = "crate::optional_bool")]
    pub graphs_plain: Option<bool>,
    /// `RouterOS` `graphs-secure` field.
    #[serde(rename = "graphs-secure", deserialize_with = "crate::optional_bool")]
    pub graphs_secure: Option<bool>,
    /// `RouterOS` `index-plain` field.
    #[serde(rename = "index-plain", deserialize_with = "crate::optional_bool")]
    pub index_plain: Option<bool>,
    /// `RouterOS` `index-secure` field.
    #[serde(rename = "index-secure", deserialize_with = "crate::optional_bool")]
    pub index_secure: Option<bool>,
    /// `RouterOS` `rest-plain` field.
    #[serde(rename = "rest-plain", deserialize_with = "crate::optional_bool")]
    pub rest_plain: Option<bool>,
    /// `RouterOS` `rest-secure` field.
    #[serde(rename = "rest-secure", deserialize_with = "crate::optional_bool")]
    pub rest_secure: Option<bool>,
    /// `RouterOS` `scep-plain` field.
    #[serde(rename = "scep-plain", deserialize_with = "crate::optional_bool")]
    pub scep_plain: Option<bool>,
    /// `RouterOS` `webfig-plain` field.
    #[serde(rename = "webfig-plain", deserialize_with = "crate::optional_bool")]
    pub webfig_plain: Option<bool>,
    /// `RouterOS` `webfig-secure` field.
    #[serde(rename = "webfig-secure", deserialize_with = "crate::optional_bool")]
    pub webfig_secure: Option<bool>,
}

/// Response row from `/ip/service/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpService {
    /// Source prefixes from which the service is available.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub available_from: Vec<IpPrefix>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this ip service.
    pub name: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub port: Option<u16>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Addresses allowed to access the IP service.
    pub address: Vec<IpPrefix>,
    /// Certificate associated with the service.
    pub certificate: Option<String>,
    /// TLS protocol version required by the service.
    pub tls_version: Option<TlsVersion>,
    /// VRF name.
    pub vrf: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether `RouterOS` considers this row invalid.
    pub invalid: Option<bool>,
    /// Current service connection identifier or count.
    pub connection: Option<String>,
    /// Whether this service row was created dynamically by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Local endpoint of a dynamic service connection.
    pub local: Option<String>,
    /// Maximum concurrent service sessions.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_sessions: Option<u32>,
    /// Transport protocol used by the service.
    pub proto: Option<String>,
    /// Remote endpoint of a dynamic service connection.
    pub remote: Option<String>,
}
