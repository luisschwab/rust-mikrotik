// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/active-peers/print`, `/ip/ipsec/installed-sa/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::IkeSpi;
use crate::primitives::IpEndpointAddress;
use crate::primitives::IpsecPeerState;
use crate::primitives::IpsecSaLifetime;
use crate::primitives::IpsecSpi;
use crate::primitives::RouterOsDateTime;
use crate::primitives::RouterOsDuration;
use crate::primitives::SensitiveString;

/// Which endpoint initiated phase one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpsecPeerSide {
    /// Locally initiated negotiation.
    Initiator,
    /// Remotely initiated negotiation.
    Responder,
}

/// Installed association lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpsecSaState {
    /// Allocated before key installation.
    Larval,
    /// Usable association with installed keys.
    Mature,
    /// Soft lifetime reached, awaiting replacement or hard expiry.
    Dying,
    /// Association is no longer usable.
    Dead,
}

/// Response row from `/ip/ipsec/active-peers/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecActivePeer {
    /// Operator comment when the runtime menu supplies one.
    pub comment: Option<String>,
    /// Internal row identifier, distinct from the authenticated identity.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub row_id: Option<RouterOsId>,
    /// Authenticated remote identity when supplied by the release.
    pub id: Option<String>,
    /// Local phase-one endpoint.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Remote phase-one endpoint.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub remote_address: Option<IpAddr>,
    /// Remote mode-config address when assigned.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dynamic_address: Option<IpAddr>,
    /// Remote IKE port.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
    /// Elapsed time since the last received peer message.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub last_seen: Option<RouterOsDuration>,
    /// Elapsed negotiation uptime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// Whether the peer uses NAT traversal.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub natt_peer: Option<bool>,
    /// Whether the remote endpoint initiated negotiation.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub responder: Option<bool>,
    /// Whether a post-quantum preshared key is active.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub ppk: Option<bool>,
    /// Number of active phase-two associations.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ph2_total: Option<u32>,
    /// Received protected traffic bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_bytes: Option<u64>,
    /// Received protected packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub rx_packets: Option<u64>,
    /// Transmitted protected traffic bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_bytes: Option<u64>,
    /// Transmitted protected packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub tx_packets: Option<u64>,
    /// Local negotiation role.
    pub side: Option<IpsecPeerSide>,
    /// Native negotiation state, including intermediate phases.
    pub state: Option<IpsecPeerState>,
    /// 64-bit initiator SPI.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub spii: Option<IkeSpi>,
    /// 64-bit responder SPI.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub spir: Option<IkeSpi>,
}

/// Response row from `/ip/ipsec/installed-sa/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecInstalledSa {
    /// Internal association row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Whether this association uses ESP.
    #[serde(rename = "ESP", deserialize_with = "crate::optional_bool")]
    pub esp: Option<bool>,
    /// Whether this association uses AH.
    #[serde(rename = "AH", deserialize_with = "crate::optional_bool")]
    pub ah: Option<bool>,
    /// Source tunnel endpoint, including a selector on transient larval associations.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub src_address: Option<IpEndpointAddress>,
    /// Destination tunnel endpoint, including a selector when supplied.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpEndpointAddress>,
    /// 32-bit security parameter index.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub spi: Option<IpsecSpi>,
    /// Association lifecycle state.
    pub state: Option<IpsecSaState>,
    /// Soft rekey and hard expiry lifetimes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub add_lifetime: Option<IpsecSaLifetime>,
    /// Local date/time of association installation.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub addtime: Option<RouterOsDateTime>,
    /// Remaining association lifetime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub expires_in: Option<RouterOsDuration>,
    /// Negotiated authentication algorithm.
    pub auth_algorithm: Option<String>,
    /// Negotiated encryption algorithm.
    pub enc_algorithm: Option<String>,
    /// Encryption key length in bits.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub enc_key_size: Option<u16>,
    /// Authentication key material; excluded from public serialization.
    #[serde(skip_serializing)]
    pub auth_key: Option<SensitiveString>,
    /// Encryption key material; excluded from public serialization.
    #[serde(skip_serializing)]
    pub enc_key: Option<SensitiveString>,
    /// Bytes processed by this association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub current_bytes: Option<u64>,
    /// Packets processed by this association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub current_packets: Option<u64>,
    /// Native accelerated-AEAD capability flag.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub hw_aead: Option<bool>,
    /// Replay window reported by the association.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub replay: Option<u32>,
    /// Whether protected traffic has been observed.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub seen_traffic: Option<bool>,
}
