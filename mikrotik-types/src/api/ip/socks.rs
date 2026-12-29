// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/socks/access/print`, `/ip/socks/print`, `/ip/socks/connections/print`, `/ip/socks/users/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::SocksConnectionType;
use crate::primitives::SocksEndpointAddress;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/ip/socks/access/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SocksAccess {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rule action.
    pub action: Option<String>,
    /// Destination address or range.
    pub dst_address: Option<String>,
    /// Destination port or range.
    pub dst_port: Option<String>,
    /// Source address or range.
    pub src_address: Option<String>,
    /// Source port or range.
    pub src_port: Option<String>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment where supported.
    pub comment: Option<String>,
}

/// Response row from `/ip/socks/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Socks {
    /// SOCKS authentication method.
    pub auth_method: Option<String>,
    /// VRF name.
    pub vrf: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Idle timeout for SOCKS connections.
    pub connection_idle_timeout: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Maximum concurrent SOCKS connections.
    pub max_connections: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub port: Option<u16>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// `RouterOS` version associated with this entry.
    pub version: Option<u8>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this feature is enabled.
    pub enabled: Option<bool>,
}

/// `/ip/socks/connections/print` runtime connections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SocksConnection {
    /// Internal runtime connection ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Source endpoint; v7 may omit the IP while preserving `:port`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub src_address: Option<SocksEndpointAddress>,
    /// Destination endpoint.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<SocksEndpointAddress>,
    /// Documented incoming, outgoing, or newly initiated direction.
    #[serde(rename = "type")]
    pub connection_type: Option<SocksConnectionType>,
    /// Transmitted bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx: Option<u64>,
    /// Received bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx: Option<u64>,
}

/// Response row from `/ip/socks/users/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SocksUser {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// SOCKS account name.
    pub name: Option<String>,
    /// Account password, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
    /// Per-account rate limit expression.
    pub rate_limit: Option<String>,
    /// Whether only one session may use this account.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub only_one: Option<bool>,
    /// Whether the account is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
