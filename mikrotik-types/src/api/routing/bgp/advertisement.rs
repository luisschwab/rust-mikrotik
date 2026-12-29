// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bgp/advertisements/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::BgpAddressFamily;
use crate::primitives::BgpOrigin;
use crate::primitives::BgpPeerName;
use crate::primitives::ip::IpPrefix;

/// Response row from `/routing/bgp/advertisements/print`.
///
/// v6 supplies a row ID and `prefix`; v7 supplies `dst`, the address family, and
/// an AS path, without an ID. Numeric v7 origins decode to the same domain as
/// named v6 origins. AS paths retain wire text until more segment forms are captured.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpAdvertisement {
    /// Multi-exit discriminator.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub med: Option<u32>,
    /// v6 internal advertisement row ID; absent on captured v7 rows.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Advertised destination, named `dst` on v7.
    #[serde(alias = "dst", deserialize_with = "crate::optional_from_str")]
    pub prefix: Option<IpPrefix>,
    /// Configured v6 peer name or active v7 peer name.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub peer: Option<BgpPeerName>,
    /// Next hop sent with the advertisement.
    #[serde(rename = "nexthop", deserialize_with = "crate::optional_from_str")]
    pub next_hop: Option<IpAddr>,
    /// BGP origin attribute, accepting named and numeric wire forms.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub origin: Option<BgpOrigin>,
    /// Address-family label supplied by v7, such as `ip`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub afi: Option<BgpAddressFamily>,
    /// AS-path segment rendering supplied by v7, such as `sequence 65001`.
    pub as_path: Option<String>,
}
