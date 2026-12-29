// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/mme/print`, `/routing/mme/interface/print`, `/routing/mme/network/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/routing/mme/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingMme {
    /// Bidirectional timeout as reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bidirectional_timeout: Option<u32>,
    /// Gateway class selection.
    pub gateway_class: Option<String>,
    /// Interval between gateway keepalives.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub gateway_keepalive: Option<RouterOsDuration>,
    /// Gateway selection policy.
    pub gateway_selection: Option<String>,
    /// Route origination interval.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub origination_interval: Option<RouterOsDuration>,
    /// Preferred gateway address.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub preferred_gateway: Option<IpAddr>,
    /// MME route timeout.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub timeout: Option<RouterOsDuration>,
    /// Time-to-live used for MME packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub ttl: Option<u8>,
}

/// A `RouterOS` 6 `/routing/mme/interface/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingMmeInterfaceV6 {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Participating interface.
    pub interface: Option<String>,
    /// Whether this interface only listens for MME messages.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub passive: Option<bool>,
    /// Whether this interface is primary.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub primary: Option<bool>,
    /// Received MME messages.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub messages_rx: Option<u64>,
    /// Transmitted MME messages.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub messages_tx: Option<u64>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}

/// A `RouterOS` 6 `/routing/mme/network/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingMmeNetworkV6 {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Network advertised by MME.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub network: Option<IpPrefix>,
    /// Whether this row is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
