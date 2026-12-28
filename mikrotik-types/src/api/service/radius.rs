// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/radius/incoming/print`, `/radius/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/radius/incoming/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RadiusIncoming {
    /// VRF name.
    pub vrf: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub port: Option<u16>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether incoming requests are accepted.
    pub accept: Option<bool>,
}

/// Response row from `/radius/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RadiusServer {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// RADIUS server address.
    pub address: Option<IpAddr>,
    /// Source address used for RADIUS requests.
    pub src_address: Option<IpAddr>,
    /// Services using this RADIUS server.
    pub service: Option<String>,
    /// Called station identifier, where configured.
    pub called_id: Option<String>,
    /// Authentication domain.
    pub domain: Option<String>,
    /// Authentication realm.
    pub realm: Option<String>,
    /// RADIUS transport protocol.
    pub protocol: Option<String>,
    /// Shared secret, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub secret: Option<SensitiveString>,
    /// Authentication port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub authentication_port: Option<u16>,
    /// Accounting port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub accounting_port: Option<u16>,
    /// Timeout as reported by `RouterOS`.
    pub timeout: Option<RouterOsDuration>,
    /// RADSEC timeout on releases that expose it.
    pub radsec_timeout: Option<RouterOsDuration>,
    /// Client certificate name.
    pub certificate: Option<String>,
    /// Message authenticator policy.
    pub require_message_auth: Option<String>,
    /// Release-specific status text; an unused server reports an empty value.
    pub status: Option<String>,
    /// Whether this server is an accounting backup.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub accounting_backup: Option<bool>,
    /// Whether this server is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
