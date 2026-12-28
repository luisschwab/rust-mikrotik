// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/ovpn-server/server/print`, `/interface/ovpn-client/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::TlsVersion;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;

/// Response row from `/interface/ovpn-server/server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceOvpnServerServer {
    /// Internal `RouterOS` row ID, present for named `OpenVPN` servers.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Name of the `OpenVPN` server row.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// User-supplied comment on this named server.
    pub comment: Option<String>,
    /// Whether this server is disabled.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether this server is inactive.
    #[serde(rename = "inactive", deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Whether IPv6 is available on the TUN device.
    #[serde(rename = "enable-tun-ipv6", deserialize_with = "crate::optional_bool")]
    pub enable_tun_ipv6: Option<bool>,
    /// IPv6 prefix length used for TUN clients.
    #[serde(rename = "ipv6-prefix-len", deserialize_with = "crate::optional_from_str")]
    pub ipv6_prefix_len: Option<u8>,
    /// `OpenVPN` transport protocol.
    #[serde(rename = "protocol")]
    pub protocol: Option<String>,
    /// Client gateway redirection policy.
    #[serde(rename = "redirect-gateway")]
    pub redirect_gateway: Option<String>,
    /// Session renegotiation interval.
    #[serde(rename = "reneg-sec")]
    pub reneg_sec: Option<String>,
    /// Allowed TLS versions.
    #[serde(rename = "tls-version")]
    pub tls_version: Option<TlsVersion>,
    /// IPv6 address assigned to the TUN server.
    #[serde(rename = "tun-server-ipv6")]
    pub tun_server_ipv6: Option<String>,
    /// Server user authentication method.
    #[serde(rename = "user-auth-method")]
    pub user_auth_method: Option<String>,
    /// Routing table for `OpenVPN` sessions.
    #[serde(rename = "vrf")]
    pub vrf: Option<String>,
    /// `RouterOS` `auth` field.
    #[serde(rename = "auth")]
    pub auth: Option<String>,
    /// `RouterOS` `certificate` field.
    #[serde(rename = "certificate")]
    pub certificate: Option<String>,
    /// `RouterOS` `cipher` field.
    #[serde(rename = "cipher")]
    pub cipher: Option<String>,
    /// `RouterOS` `default-profile` field.
    #[serde(rename = "default-profile")]
    pub default_profile: Option<String>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// `RouterOS` `keepalive-timeout` field.
    #[serde(rename = "keepalive-timeout")]
    pub keepalive_timeout: Option<String>,
    /// `RouterOS` `mac-address` field.
    #[serde(rename = "mac-address")]
    pub mac_address: Option<String>,
    /// `RouterOS` `max-mtu` field.
    #[serde(rename = "max-mtu", deserialize_with = "crate::optional_from_str")]
    pub max_mtu: Option<u16>,
    /// `RouterOS` `mode` field.
    #[serde(rename = "mode")]
    pub mode: Option<String>,
    /// `RouterOS` `netmask` field.
    #[serde(rename = "netmask")]
    pub netmask: Option<String>,
    /// `RouterOS` `port` field.
    #[serde(rename = "port", deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// IPv4 routes sent to connected clients, in the `RouterOS` wire format.
    #[serde(rename = "push-routes")]
    pub push_routes: Option<String>,
    /// IPv6 routes sent to connected clients on releases that support them.
    #[serde(rename = "push-routes-ipv6")]
    pub push_routes_ipv6: Option<String>,
    /// `RouterOS` `require-client-certificate` field.
    #[serde(rename = "require-client-certificate", deserialize_with = "crate::optional_bool")]
    pub require_client_certificate: Option<bool>,
}

/// Response row from `/interface/ovpn-client/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct OvpnClientInterface {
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
    /// Authentication algorithm.
    pub auth: Option<String>,
    /// Client certificate name.
    pub certificate: Option<String>,
    /// Encryption cipher.
    pub cipher: Option<String>,
    /// Whether the client sends disconnect notification.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disconnect_notify: Option<bool>,
    /// Hardware cryptography setting.
    pub hw_crypto: Option<String>,
    /// Interface MAC address.
    pub mac_address: Option<MacAddress>,
    /// Tunnel mode.
    pub mode: Option<String>,
    /// Server port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// Transport protocol.
    pub protocol: Option<String>,
    /// Whether pushed routes are ignored.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub route_nopull: Option<bool>,
    /// TLS version policy.
    pub tls_version: Option<TlsVersion>,
    /// Whether the peer supplies DNS settings.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_peer_dns: Option<bool>,
    /// Whether the server certificate is verified.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub verify_server_certificate: Option<bool>,
}
