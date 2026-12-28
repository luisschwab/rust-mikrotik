// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serial PPP clients can be configured without an assigned serial port.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::SerialPortReference;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/interface/ppp-client/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SerialPppClientInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Client interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Assigned serial port or unassigned sentinel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<SerialPortReference>,
    /// PPP profile name.
    pub profile: Option<String>,
    /// Allowed authentication methods.
    pub allow: Option<String>,
    /// Authentication user name.
    pub user: Option<String>,
    /// Authentication password, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
    /// Modem initialization commands, which may embed credentials.
    #[serde(skip_serializing)]
    pub modem_init: Option<SensitiveString>,
    /// Modem dial command prefix.
    pub dial_command: Option<String>,
    /// Destination dial string.
    pub phone: Option<String>,
    /// Multilink receive unit or disabled sentinel.
    pub mrru: Option<String>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Whether the port uses a null modem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub null_modem: Option<bool>,
    /// Whether traffic activates dialing.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dial_on_demand: Option<bool>,
    /// Whether negotiation installs a default route.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_default_route: Option<bool>,
    /// Whether peer DNS settings are installed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_peer_dns: Option<bool>,
    /// Whether a session is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the client is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Port data channel index.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub data_channel: Option<u32>,
    /// Port information channel index.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub info_channel: Option<u32>,
    /// Administrative distance of the negotiated default route.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub default_route_distance: Option<u32>,
    /// Transmit MTU ceiling.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_mtu: Option<Mtu>,
    /// Receive MRU ceiling.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_mru: Option<Mtu>,
    /// Keepalive timeout.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub keepalive_timeout: Option<RouterOsDuration>,
}

/// Response row from `/interface/ppp-server/print` for serial PPP listeners.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SerialPppServerInterface {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Server interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Assigned serial port or unassigned sentinel.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<SerialPortReference>,
    /// Allowed authentication methods.
    pub authentication: Option<String>,
    /// PPP profile name.
    pub profile: Option<String>,
    /// Multilink receive unit or disabled sentinel.
    pub mrru: Option<String>,
    /// Modem initialization commands, which may embed credentials.
    #[serde(skip_serializing)]
    pub modem_init: Option<SensitiveString>,
    /// Operator comment.
    pub comment: Option<String>,
    /// Port data channel index.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub data_channel: Option<u32>,
    /// Rings before answering a call.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ring_count: Option<u32>,
    /// Transmit MTU ceiling.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_mtu: Option<Mtu>,
    /// Receive MRU ceiling.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub max_mru: Option<Mtu>,
    /// Whether the port uses a null modem.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub null_modem: Option<bool>,
    /// Whether a session is running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the server is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
