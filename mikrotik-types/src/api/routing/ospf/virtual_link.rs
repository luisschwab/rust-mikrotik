// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/ospf/virtual-link/print`.

use alloc::string::String;
use core::net::Ipv4Addr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;

/// Authentication methods captured from legacy virtual-link setters and prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OspfVirtualLinkAuthentication {
    /// No authentication.
    None,
    /// Simple password authentication.
    Simple,
    /// MD5 authentication with a configured key identifier.
    Md5,
}

/// A `/routing/ospf/virtual-link/print` configuration row on `RouterOS` 6.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingOspfVirtualLinkV6 {
    /// Internal `RouterOS` row identifier.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Remote OSPF router identifier.
    pub neighbor_id: Option<Ipv4Addr>,
    /// Name of the non-backbone area traversed by this virtual link.
    pub transit_area: Option<String>,
    /// Link authentication method.
    pub authentication: Option<OspfVirtualLinkAuthentication>,
    /// Authentication secret, excluded from serialized public snapshots.
    #[serde(skip_serializing)]
    pub authentication_key: Option<SensitiveString>,
    /// Authentication key identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub authentication_key_id: Option<u32>,
    /// Configured protocol instance identifier.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub instance_id: Option<u32>,
    /// Whether this virtual link uses BFD.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_bfd: Option<bool>,
    /// Whether current dependencies leave the link invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Whether this virtual link is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied configuration comment.
    pub comment: Option<String>,
}
