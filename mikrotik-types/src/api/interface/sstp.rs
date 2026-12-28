// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/sstp-server/server/print`, `/interface/sstp-client/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::TlsVersion;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;

/// Response row from `/interface/sstp-server/server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceSstpServerServer {
    /// `RouterOS` `authentication` field.
    #[serde(rename = "authentication")]
    pub authentication: Option<String>,
    /// `RouterOS` `certificate` field.
    #[serde(rename = "certificate")]
    pub certificate: Option<String>,
    /// `RouterOS` `ciphers` field.
    #[serde(rename = "ciphers")]
    pub ciphers: Option<String>,
    /// `RouterOS` `default-profile` field.
    #[serde(rename = "default-profile")]
    pub default_profile: Option<String>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// `RouterOS` `force-aes` field.
    #[serde(rename = "force-aes")]
    pub force_aes: Option<String>,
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
    /// `RouterOS` `pfs` field.
    #[serde(rename = "pfs")]
    pub pfs: Option<String>,
    /// `RouterOS` `port` field.
    #[serde(rename = "port")]
    pub port: Option<String>,
    /// `RouterOS` `tls-version` field.
    #[serde(rename = "tls-version")]
    pub tls_version: Option<TlsVersion>,
    /// `RouterOS` `verify-client-certificate` field.
    #[serde(rename = "verify-client-certificate")]
    pub verify_client_certificate: Option<String>,
}

/// Response row from `/interface/sstp-client/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct SstpClientInterface {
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
    /// Whether a server-name indication is sent.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub add_sni: Option<bool>,
    /// Authentication methods.
    pub authentication: Option<String>,
    /// Client certificate name.
    pub certificate: Option<String>,
    /// Allowed TLS ciphers.
    pub ciphers: Option<String>,
    /// HTTP proxy address.
    pub http_proxy: Option<String>,
    /// Hardware cryptography setting.
    pub hw_crypto: Option<String>,
    /// Perfect-forward-secrecy mode.
    pub pfs: Option<String>,
    /// Server TCP port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// HTTP proxy port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub proxy_port: Option<u16>,
    /// TLS version policy.
    pub tls_version: Option<TlsVersion>,
    /// Whether the server address is checked against its certificate.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub verify_server_address_from_certificate: Option<bool>,
    /// Whether the server certificate is verified.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub verify_server_certificate: Option<bool>,
}
