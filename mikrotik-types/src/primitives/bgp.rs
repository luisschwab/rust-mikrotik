// SPDX-License-Identifier: MIT OR Apache-2.0

//! BGP route origin and active session references.

use alloc::borrow::ToOwned as _;
use alloc::string::String;
use alloc::string::ToString as _;
use core::convert::Infallible;
use core::fmt;
use core::net::Ipv4Addr;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::parse_non_empty;

/// Local BGP relationship, retaining role labels introduced by other releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum BgpRole {
    /// External peers belong to different autonomous systems.
    External,
    /// Internal peers belong to the same autonomous system.
    Internal,
    /// Preserve another relationship without treating it as internal or external.
    Unknown(String),
}
impl FromStr for BgpRole {
    type Err = Infallible;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        Ok(match wire {
            "ebgp" => Self::External,
            "ibgp" => Self::Internal,
            other => Self::Unknown(other.to_owned()),
        })
    }
}
impl From<String> for BgpRole {
    fn from(wire: String) -> Self {
        match wire.as_str() {
            "ebgp" => Self::External,
            "ibgp" => Self::Internal,
            _ => Self::Unknown(wire),
        }
    }
}
impl From<BgpRole> for String {
    fn from(value: BgpRole) -> Self {
        value.to_string()
    }
}
impl fmt::Display for BgpRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::External => "ebgp",
            Self::Internal => "ibgp",
            Self::Unknown(wire) => wire,
        })
    }
}

/// Origin attribute advertised with a BGP route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum BgpOrigin {
    /// Originated through an interior gateway protocol.
    Igp,
    /// Originated through the exterior gateway protocol.
    Egp,
    /// Origin information is incomplete.
    Incomplete,
    /// Preserve an origin value introduced by another release.
    Unknown(String),
}
impl BgpOrigin {
    /// Normalize named v6 origins and numeric v7 advertisement codes.
    fn from_wire(wire: &str) -> Self {
        match wire {
            "igp" | "0" => Self::Igp,
            "egp" | "1" => Self::Egp,
            "incomplete" | "2" => Self::Incomplete,
            other => Self::Unknown(other.to_owned()),
        }
    }
}
impl FromStr for BgpOrigin {
    type Err = Infallible;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_wire(wire))
    }
}
impl fmt::Display for BgpOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Igp => "igp",
            Self::Egp => "egp",
            Self::Incomplete => "incomplete",
            Self::Unknown(wire) => wire,
        })
    }
}

/// A nonempty active BGP session name referenced by a learned route.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BgpSessionName(String);
impl BgpSessionName {
    /// Return the exact session name without normalizing its spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl FromStr for BgpSessionName {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        parse_non_empty(wire).map(Self)
    }
}
impl fmt::Display for BgpSessionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl TryFrom<String> for BgpSessionName {
    type Error = ParseError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<BgpSessionName> for String {
    fn from(value: BgpSessionName) -> Self {
        value.0
    }
}

impl From<String> for BgpOrigin {
    fn from(wire: String) -> Self {
        Self::from_wire(&wire)
    }
}
impl From<BgpOrigin> for String {
    fn from(value: BgpOrigin) -> Self {
        value.to_string()
    }
}
/// A nonempty configured or active peer name referenced by an advertisement.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BgpPeerName(String);
impl BgpPeerName {
    /// Return the exact peer name without normalizing its spelling.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl FromStr for BgpPeerName {
    type Err = ParseError;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        parse_non_empty(wire).map(Self)
    }
}
impl fmt::Display for BgpPeerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl TryFrom<String> for BgpPeerName {
    type Error = ParseError;
    fn try_from(wire: String) -> Result<Self, Self::Error> {
        wire.parse()
    }
}
impl From<BgpPeerName> for String {
    fn from(value: BgpPeerName) -> Self {
        value.0
    }
}

/// BGP address families advertised or exchanged by a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum BgpAddressFamily {
    /// IPv4 unicast (`ip`).
    Ipv4,
    /// IPv6 unicast (`ipv6`).
    Ipv6,
    /// Layer-2 VPN (`l2vpn`).
    L2Vpn,
    /// Cisco Layer-2 VPN (`l2vpn-cisco`).
    L2VpnCisco,
    /// IPv4 VPN (`vpnv4`).
    Vpnv4,
    /// IPv6 VPN (`vpnv6`).
    Vpnv6,
    /// Ethernet VPN (`evpn`).
    Evpn,
    /// Preserve a family introduced by another release.
    Unknown(String),
}
impl BgpAddressFamily {
    /// Decode the documented family labels without discarding future labels.
    fn from_wire(wire: &str) -> Self {
        match wire {
            "ip" => Self::Ipv4,
            "ipv6" => Self::Ipv6,
            "l2vpn" => Self::L2Vpn,
            "l2vpn-cisco" => Self::L2VpnCisco,
            "vpnv4" => Self::Vpnv4,
            "vpnv6" => Self::Vpnv6,
            "evpn" => Self::Evpn,
            other => Self::Unknown(other.to_owned()),
        }
    }
}
impl FromStr for BgpAddressFamily {
    type Err = Infallible;
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_wire(wire))
    }
}
impl From<String> for BgpAddressFamily {
    fn from(wire: String) -> Self {
        Self::from_wire(&wire)
    }
}
impl From<BgpAddressFamily> for String {
    fn from(value: BgpAddressFamily) -> Self {
        value.to_string()
    }
}
impl fmt::Display for BgpAddressFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ipv4 => "ip",
            Self::Ipv6 => "ipv6",
            Self::L2Vpn => "l2vpn",
            Self::L2VpnCisco => "l2vpn-cisco",
            Self::Vpnv4 => "vpnv4",
            Self::Vpnv6 => "vpnv6",
            Self::Evpn => "evpn",
            Self::Unknown(wire) => wire,
        })
    }
}

/// BGP route distinguisher in ASN:number or IPv4:number wire syntax.
/// Administrator and assigned-number widths follow [RFC 4364 section 4.2](https://www.rfc-editor.org/rfc/rfc4364.html#section-4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct BgpRouteDistinguisher(String);
impl FromStr for BgpRouteDistinguisher {
    type Err = ParseError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (administrator, assigned) = value.split_once(':').ok_or(ParseError::BgpRouteDistinguisher)?;
        let assigned = assigned.parse::<u32>().map_err(|_| ParseError::BgpRouteDistinguisher)?;
        let narrow_assigned = if administrator.parse::<Ipv4Addr>().is_ok() {
            true
        } else {
            administrator
                .parse::<u32>()
                .map_err(|_| ParseError::BgpRouteDistinguisher)?
                > u32::from(u16::MAX)
        };
        if narrow_assigned && assigned > u32::from(u16::MAX) {
            return Err(ParseError::BgpRouteDistinguisher);
        }
        Ok(Self(value.into()))
    }
}
impl fmt::Display for BgpRouteDistinguisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl<'de> Deserialize<'de> for BgpRouteDistinguisher {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
