// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/rip/interface/print`, `/routing/rip/interface-template/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::SensitiveString;

/// A `/routing/rip/interface/print` row across `RouterOS` 6 and 7.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingRipInterfaceV6 {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Attached interface name.
    pub interface: Option<String>,
    /// Attached interface address on v7 in `RouterOS` wire syntax.
    pub address: Option<String>,
    /// Parent RIP instance on v7.
    pub instance: Option<String>,
    /// Whether the interface only receives routes.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub passive: Option<bool>,
    /// Accepted RIP versions.
    pub receive: Option<String>,
    /// Sent RIP versions.
    pub send: Option<String>,
    /// Authentication mode.
    pub authentication: Option<String>,
    /// Authentication secret, excluded from public snapshots.
    #[serde(skip_serializing)]
    pub authentication_key: Option<SensitiveString>,
    /// Authentication key chain name.
    pub key_chain: Option<String>,
    /// Incoming prefix list name, empty when unset.
    pub in_prefix_list: Option<String>,
    /// Outgoing prefix list name, empty when unset.
    pub out_prefix_list: Option<String>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies make this entry invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// A `/routing/rip/interface-template/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingRipInterfaceTemplate {
    /// Explicit source addresses used by matched interfaces.
    #[serde(deserialize_with = "crate::comma_list_from_str")]
    pub source_addresses: Vec<IpAddr>,
    /// Diagnostic explaining why a template cannot participate in RIP.
    #[serde(rename = ".about")]
    pub about: Option<String>,
    /// Additional metric applied to routes learned on matched interfaces.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub cost: Option<u32>,
    /// Whether routes are suppressed on the interface that learned them.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub split_horizon: Option<bool>,
    /// Whether suppressed routes are advertised with an unreachable metric.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub poison_reverse: Option<bool>,
    /// Whether BFD monitors RIP peers.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub use_bfd: Option<bool>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row ID in `RouterOS` template order, when reported.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Parent RIP instance name.
    pub instance: Option<String>,
    /// Matched interface expression.
    pub interfaces: Option<String>,
    /// Whether this template is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
}
