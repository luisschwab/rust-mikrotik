// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/interface` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::interface::InterfaceName;
use crate::primitives::interface::Mtu;
use crate::primitives::ip::MacAddress;

/// Response row from `/interface/l2tp-server/server/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfaceL2tpServerServer {
    /// `IPsec` pre-shared key, excluded from public serialization.
    #[serde(rename = "ipsec-secret", skip_serializing)]
    pub ipsec_secret: Option<SensitiveString>,
    /// `L2TPv3` circuit identifier, including an explicit empty unconfigured value.
    #[serde(rename = "l2tpv3-circuit-id")]
    pub l2tpv3_circuit_id: Option<String>,
    /// `RouterOS` `accept-proto-version` field.
    #[serde(rename = "accept-proto-version")]
    pub accept_proto_version: Option<String>,
    /// `RouterOS` `accept-pseudowire-type` field.
    #[serde(rename = "accept-pseudowire-type")]
    pub accept_pseudowire_type: Option<String>,
    /// `RouterOS` `allow-fast-path` field.
    #[serde(rename = "allow-fast-path")]
    pub allow_fast_path: Option<String>,
    /// `RouterOS` `authentication` field.
    #[serde(rename = "authentication")]
    pub authentication: Option<String>,
    /// `RouterOS` `caller-id-type` field.
    #[serde(rename = "caller-id-type")]
    pub caller_id_type: Option<String>,
    /// `RouterOS` `default-profile` field.
    #[serde(rename = "default-profile")]
    pub default_profile: Option<String>,
    /// `RouterOS` `enabled` field.
    #[serde(rename = "enabled", deserialize_with = "crate::optional_bool")]
    pub enabled: Option<bool>,
    /// `RouterOS` `keepalive-timeout` field.
    #[serde(rename = "keepalive-timeout")]
    pub keepalive_timeout: Option<String>,
    /// `RouterOS` `l2tpv3-cookie-length` field.
    #[serde(rename = "l2tpv3-cookie-length")]
    pub l2tpv3_cookie_length: Option<String>,
    /// `RouterOS` `l2tpv3-digest-hash` field.
    #[serde(rename = "l2tpv3-digest-hash")]
    pub l2tpv3_digest_hash: Option<String>,
    /// `RouterOS` `max-mru` field.
    #[serde(rename = "max-mru")]
    pub max_mru: Option<Mtu>,
    /// `RouterOS` `max-mtu` field.
    #[serde(rename = "max-mtu")]
    pub max_mtu: Option<Mtu>,
    /// `RouterOS` `max-sessions` field.
    #[serde(rename = "max-sessions")]
    pub max_sessions: Option<String>,
    /// `RouterOS` `mrru` field.
    #[serde(rename = "mrru")]
    pub mrru: Option<String>,
    /// `RouterOS` `one-session-per-host` field.
    #[serde(rename = "one-session-per-host")]
    pub one_session_per_host: Option<String>,
    /// `RouterOS` `use-ipsec` field.
    #[serde(rename = "use-ipsec")]
    pub use_ipsec: Option<String>,
}

/// An `/interface/l2tp-ether/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct L2tpEtherInterface {
    /// `IPsec` authentication secret, excluded from snapshots.
    #[serde(skip_serializing)]
    pub ipsec_secret: Option<SensitiveString>,

    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Interface name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub name: Option<InterfaceName>,
    /// Remote peer address or host name.
    pub connect_to: Option<String>,
    /// `L2TPv3` circuit identifier required by newer `RouterOS` mutations.
    pub circuit_id: Option<String>,
    /// Whether the forwarding fast path is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_fast_path: Option<bool>,
    /// L2TP cookie size in bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cookie_length: Option<u8>,
    /// Digest algorithm used by the tunnel.
    pub digest_hash: Option<String>,
    /// L2TP protocol version as reported by `RouterOS`.
    pub l2tp_proto_version: Option<String>,
    /// Interface MAC address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mac_address: Option<MacAddress>,
    /// Interface MTU, including `RouterOS`'s `auto` setting.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub mtu: Option<Mtu>,
    /// Whether the tunnel is currently running.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub running: Option<bool>,
    /// Whether the tunnel uses unmanaged mode.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub unmanaged: Option<bool>,
    /// `IPsec` policy, including `required` where supported.
    pub use_ipsec: Option<String>,
    /// Whether the L2-specific sublayer is enabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_l2_specific_sublayer: Option<bool>,
    /// Whether this interface is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// Response row from `/interface/l2tp-client/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct L2tpClientInterface {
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
    /// Allowed authentication methods.
    pub allow: Option<String>,
    /// Whether fast path is allowed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub allow_fast_path: Option<bool>,
    /// `IPsec` shared secret, excluded from serialized snapshots.
    #[serde(skip_serializing)]
    pub ipsec_secret: Option<SensitiveString>,
    /// L2TP protocol version.
    pub l2tp_proto_version: Option<String>,
    /// `L2TPv3` circuit identifier.
    pub l2tpv3_circuit_id: Option<String>,
    /// `L2TPv3` cookie length.
    pub l2tpv3_cookie_length: Option<String>,
    /// `L2TPv3` digest algorithm.
    pub l2tpv3_digest_hash: Option<String>,
    /// Whether the source port is randomized.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub random_source_port: Option<bool>,
    /// Source address for the tunnel.
    pub src_address: Option<String>,
    /// `IPsec` policy for this L2TP client.
    pub use_ipsec: Option<String>,
    /// Whether the peer supplies DNS settings.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_peer_dns: Option<bool>,
}
