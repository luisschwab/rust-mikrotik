// SPDX-License-Identifier: MIT OR Apache-2.0

//! 802.1X server configuration rows.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;
use crate::primitives::system::RouterOsDuration;

/// An `/interface/dot1x/client/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Dot1xClient {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface running the supplicant.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Supplicant identity.
    pub identity: Option<String>,
    /// Anonymous identity for the outer EAP exchange.
    pub anon_identity: Option<String>,
    /// Certificate selected for EAP authentication.
    pub certificate: Option<String>,
    /// EAP methods in `RouterOS` wire syntax.
    pub eap_methods: Option<String>,
    /// EAP password, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub password: Option<SensitiveString>,
    /// Current authentication status.
    pub status: Option<String>,
    /// Whether the client is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// Authentication method accepted by a DOT1X server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dot1xAuthType {
    /// IEEE 802.1X authentication.
    #[serde(rename = "dot1x")]
    Dot1x,
    /// MAC address authentication.
    #[serde(rename = "mac-auth")]
    MacAuth,
}

impl FromStr for Dot1xAuthType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "dot1x" => Ok(Self::Dot1x),
            "mac-auth" => Ok(Self::MacAuth),
            _ => Err(format!("unknown DOT1X authentication method: {value}")),
        }
    }
}

/// How a DOT1X server presents a MAC address to RADIUS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Dot1xMacAuthMode {
    /// Use the MAC address as the username.
    MacAsUsername,
    /// Use the MAC address as both username and password.
    MacAsUsernameAndPassword,
}

/// Letter case and separators in a RADIUS MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dot1xRadiusMacFormat {
    /// Uppercase octets with hyphens.
    #[serde(rename = "XX-XX-XX-XX-XX-XX")]
    UpperHyphen,
    /// Uppercase octets with colons.
    #[serde(rename = "XX:XX:XX:XX:XX:XX")]
    UpperColon,
    /// Uppercase octets without separators.
    #[serde(rename = "XXXXXXXXXXXX")]
    UpperPlain,
    /// Lowercase octets with hyphens.
    #[serde(rename = "xx-xx-xx-xx-xx-xx")]
    LowerHyphen,
    /// Lowercase octets with colons.
    #[serde(rename = "xx:xx:xx:xx:xx:xx")]
    LowerColon,
    /// Lowercase octets without separators.
    #[serde(rename = "xxxxxxxxxxxx")]
    LowerPlain,
}

/// A `/interface/dot1x/server/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Dot1xServer {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Ethernet interface controlled by this authenticator.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interface: Option<InterfaceName>,
    /// Whether RADIUS accounting is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub accounting: Option<bool>,
    /// Authentication deadline.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub auth_timeout: Option<RouterOsDuration>,
    /// Accepted authentication methods.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub auth_types: Vec<Dot1xAuthType>,
    /// Interim-accounting schedule, including `RouterOS` special values.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub interim_update: Option<RouterOsDuration>,
    /// Retransmission interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub retrans_timeout: Option<RouterOsDuration>,
    /// Guest VLAN identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub guest_vlan_id: Option<u16>,
    /// MAC authentication mode.
    pub mac_auth_mode: Option<Dot1xMacAuthMode>,
    /// RADIUS MAC address formatting mode.
    pub radius_mac_format: Option<Dot1xRadiusMacFormat>,
    /// Reauthentication period.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reauth_period: Option<RouterOsDuration>,
    /// Reauthentication deadline.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reauth_timeout: Option<RouterOsDuration>,
    /// Rejected-client VLAN identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub reject_vlan_id: Option<u16>,
    /// VLAN identifier used when RADIUS is unavailable.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub server_fail_vlan_id: Option<u16>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
