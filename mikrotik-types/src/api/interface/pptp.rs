// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/pptp-server/server/print`, `/interface/pptp-client/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;

/// Response row from `/interface/pptp-server/server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfacePptpServerServer {
    /// Device support information.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// `RouterOS` `authentication` field.
    #[serde(rename = "authentication")]
    pub authentication: Option<String>,
    /// `RouterOS` `default-profile` field.
    #[serde(rename = "default-profile")]
    pub default_profile: Option<String>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// `RouterOS` `keepalive-timeout` field.
    #[serde(rename = "keepalive-timeout")]
    pub keepalive_timeout: Option<String>,
    /// `RouterOS` `max-mru` field.
    #[serde(rename = "max-mru")]
    pub max_mru: Option<Mtu>,
    /// `RouterOS` `max-mtu` field.
    #[serde(rename = "max-mtu")]
    pub max_mtu: Option<Mtu>,
    /// `RouterOS` `mrru` field.
    #[serde(rename = "mrru")]
    pub mrru: Option<String>,
}

/// Response row from `/interface/pptp-client/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PptpClientInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Client interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Remote server address or host name.
    pub connect_to: Option<String>,
    /// Authentication user name.
    pub user: Option<String>,
    /// Authentication password, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
    /// PPP profile name.
    pub profile: Option<String>,
    /// Whether a default route is installed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_default_route: Option<bool>,
    /// Distance assigned to an added default route.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub default_route_distance: Option<u16>,
    /// Whether the client dials on demand.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dial_on_demand: Option<bool>,
    /// Keepalive timeout syntax.
    pub keepalive_timeout: Option<String>,
    /// Maximum receive unit or `auto`.
    pub max_mru: Option<Mtu>,
    /// Maximum transmit unit or `auto`.
    pub max_mtu: Option<Mtu>,
    /// Multilink receive unit or `disabled`.
    pub mrru: Option<String>,
    /// Whether the interface is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the client is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Advisory text returned by `RouterOS`.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Allowed authentication methods.
    pub allow: Option<String>,
    /// Whether the peer supplies DNS settings.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_peer_dns: Option<bool>,
}
