// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/ipsec/peer/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;
use crate::primitives::ip::IpPrefix;

/// IKE exchange mode configured on an `IPsec` peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpsecExchangeMode {
    /// `IKEv1` main mode.
    Main,
    /// `IKEv1` main mode with L2TP compatibility.
    MainL2tp,
    /// `IKEv1` aggressive mode.
    Aggressive,
    /// `IKEv2` exchange.
    Ike2,
}

/// Response row from `/ip/ipsec/peer/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct IpsecPeer {
    /// .id reported by `RouterOS`.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Name reported by `RouterOS`.
    pub name: Option<String>,
    /// Address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpPrefix>,
    /// Local address reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub local_address: Option<IpAddr>,
    /// Profile reported by `RouterOS`.
    pub profile: Option<String>,
    /// Post-quantum preshared key material, when exposed by the peer schema.
    #[serde(skip_serializing)]
    pub ppk_secret: Option<SensitiveString>,
    /// Comment reported by `RouterOS`.
    pub comment: Option<String>,
    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Dynamic reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Exchange mode reported by `RouterOS`.
    pub exchange_mode: Option<IpsecExchangeMode>,
    /// Responder reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub responder: Option<bool>,
    /// Send initial contact reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub send_initial_contact: Option<bool>,
    /// Passive reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub passive: Option<bool>,
    /// Port reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub port: Option<u16>,
}
