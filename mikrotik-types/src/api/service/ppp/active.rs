// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ppp/active/print`.

use alloc::string::String;
use alloc::string::ToString as _;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::MacAddress;
use crate::primitives::RouterOsDuration;

/// PPP service selected by a secret or reported by an active session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PppService {
    /// Allow any PPP service in a configured secret.
    Any,
    /// Asynchronous serial PPP.
    Async,
    /// ISDN PPP.
    Isdn,
    /// Layer Two Tunneling Protocol.
    L2tp,
    /// `OpenVPN`.
    Ovpn,
    /// PPP over Ethernet.
    Pppoe,
    /// Point-to-Point Tunneling Protocol.
    Pptp,
    /// Secure Socket Tunneling Protocol.
    Sstp,
}

/// Protocol-dependent caller identity; telephone and other identifiers retain wire text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum PppCallerId {
    /// Source IP address for an IP tunnel.
    Ip(IpAddr),
    /// Source MAC address for a `PPPoE` session.
    Mac(MacAddress),
    /// Other PPP services may use identifiers such as telephone numbers.
    Other(String),
}

impl From<String> for PppCallerId {
    fn from(value: String) -> Self {
        if let Ok(address) = value.parse::<IpAddr>() {
            Self::Ip(address)
        } else if let Ok(address) = value.parse::<MacAddress>() {
            Self::Mac(address)
        } else {
            Self::Other(value)
        }
    }
}

impl From<PppCallerId> for String {
    fn from(value: PppCallerId) -> Self {
        match value {
            PppCallerId::Ip(address) => address.to_string(),
            PppCallerId::Mac(address) => address.to_string(),
            PppCallerId::Other(value) => value,
        }
    }
}

/// Opaque session identifier supplied by `RouterOS`, distinct from an API row ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PppSessionId(String);

impl PppSessionId {
    /// Preserve the identifier without assuming every release uses hexadecimal syntax.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// Return the unchanged wire identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Response row from `/ppp/active/print`; no authentication password belongs in this row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PppActive {
    /// Session comment.
    pub comment: Option<String>,
    /// Internal API row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Authenticated account name.
    pub name: Option<String>,
    /// Actual protocol used by this connection.
    pub service: Option<PppService>,
    /// Assigned client IP address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub address: Option<IpAddr>,
    /// Protocol-specific caller identity.
    pub caller_id: Option<PppCallerId>,
    /// Session lifetime.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub uptime: Option<RouterOsDuration>,
    /// Whether the account was authenticated through RADIUS.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub radius: Option<bool>,
    /// Negotiated encryption and encoding expression.
    pub encoding: Option<String>,
    /// Server-assigned connection identifier.
    pub session_id: Option<PppSessionId>,
    /// Inbound transfer limit, where zero means unlimited.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub limit_bytes_in: Option<u64>,
    /// Outbound transfer limit, where zero means unlimited.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub limit_bytes_out: Option<u64>,
}
