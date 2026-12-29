// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/wireguard/print`, `/interface/wireguard/peers/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;
use crate::primitives::wireguard::WireGuardPrivateKeyValue;

/// Response row from `/interface/wireguard/print`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WireGuardInterface {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Name of this wire guard interface.
    pub name: Option<InterfaceName>,
    /// Comment configured on this wire guard interface.
    pub comment: Option<String>,
    /// Validated private key or explicit native redaction marker.
    #[serde(
        skip_serializing,
        deserialize_with = "crate::primitives::wireguard::optional_private_key"
    )]
    pub private_key: Option<WireGuardPrivateKeyValue>,
    /// Public key value.
    pub public_key: Option<String>,
    /// Configured MTU.
    pub mtu: Option<Mtu>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub listen_port: Option<u16>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this interface or service is running.
    pub running: Option<bool>,
}

impl fmt::Debug for WireGuardInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardInterface")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("comment", &self.comment)
            .field("private_key", &self.private_key.as_ref().map(|_| "<redacted>"))
            .field("public_key", &self.public_key)
            .field("mtu", &self.mtu)
            .field("listen_port", &self.listen_port)
            .field("disabled", &self.disabled)
            .field("running", &self.running)
            .finish()
    }
}

/// Response row from `/interface/wireguard/peers/print`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WireGuardPeer {
    /// Listen port in the generated client configuration.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub client_listen_port: Option<u16>,
    /// Endpoint wire text included in generated client configurations.
    pub client_endpoint: Option<String>,
    /// Private key or explicit redaction marker returned for this peer.
    #[serde(
        skip_serializing,
        deserialize_with = "crate::primitives::wireguard::optional_private_key"
    )]
    pub private_key: Option<WireGuardPrivateKeyValue>,
    /// Prefixes included in generated client configurations.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub client_allowed_address: Vec<IpPrefix>,
    /// DNS servers included in generated client configurations.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub client_dns: Vec<IpAddr>,

    /// Whether this peer only responds to incoming handshakes.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub responder: Option<bool>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this wire guard peer.
    pub name: Option<String>,
    /// Comment configured on this wire guard peer.
    pub comment: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Interface associated with this row.
    pub interface: Option<InterfaceName>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// `WireGuard` peer allowed-address prefixes.
    pub allowed_address: Vec<IpPrefix>,
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    /// Addresses assigned or advertised for the client side.
    pub client_address: Vec<IpPrefix>,
    #[serde(deserialize_with = "mikrotik_common::serde::optional_empty_from_str")]
    /// Current endpoint address, absent before any successful handshake.
    pub current_endpoint_address: Option<IpAddr>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub current_endpoint_port: Option<u16>,
    /// Configured endpoint address.
    pub endpoint_address: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Port number.
    pub endpoint_port: Option<u16>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Time elapsed since the last handshake.
    pub last_handshake: Option<RouterOsDuration>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Persistent keepalive interval.
    pub persistent_keepalive: Option<RouterOsDuration>,
    /// Public key value.
    pub public_key: Option<String>,
    /// Preshared key value.
    #[serde(skip_serializing)]
    pub preshared_key: Option<String>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Received byte count.
    pub rx: Option<u64>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Transmitted byte count.
    pub tx: Option<u64>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this row was created dynamically by `RouterOS`.
    pub dynamic: Option<bool>,
}

impl fmt::Debug for WireGuardPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardPeer")
            .field("client_listen_port", &self.client_listen_port)
            .field("client_endpoint", &self.client_endpoint)
            .field("private_key", &self.private_key)
            .field("client_allowed_address", &self.client_allowed_address)
            .field("client_dns", &self.client_dns)
            .field("responder", &self.responder)
            .field("id", &self.id)
            .field("name", &self.name)
            .field("comment", &self.comment)
            .field("interface", &self.interface)
            .field("allowed_address", &self.allowed_address)
            .field("client_address", &self.client_address)
            .field("current_endpoint_address", &self.current_endpoint_address)
            .field("current_endpoint_port", &self.current_endpoint_port)
            .field("endpoint_address", &self.endpoint_address)
            .field("endpoint_port", &self.endpoint_port)
            .field("last_handshake", &self.last_handshake)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("public_key", &self.public_key)
            .field("preshared_key", &self.preshared_key.as_ref().map(|_| "<redacted>"))
            .field("rx", &self.rx)
            .field("tx", &self.tx)
            .field("disabled", &self.disabled)
            .field("dynamic", &self.dynamic)
            .finish()
    }
}
