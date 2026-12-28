// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/bgp/template/print`.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::FirewallAddressListName;
use crate::primitives::routing::RoutingTableName;
use crate::primitives::system::RouterOsDuration;

/// Response row from `/routing/bgp/template/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BgpTemplate {
    /// Retain sent prefix attributes for saved-advertisement diagnostics.
    #[serde(rename = "output.keep-sent-attributes", deserialize_with = "crate::optional_bool")]
    pub output_keep_sent_attributes: Option<bool>,
    /// Hold interval inherited by connections using this template.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hold_time: Option<RouterOsDuration>,
    /// Keepalive interval inherited by connections using this template.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub keepalive_time: Option<RouterOsDuration>,
    /// Whether best-path selection ignores AS path length.
    #[serde(rename = "input.ignore-as-path-len", deserialize_with = "crate::optional_bool")]
    pub input_ignore_as_path_len: Option<bool>,

    /// Disabled reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Output network reported by `RouterOS`.
    #[serde(rename = "output.network", deserialize_with = "crate::optional_from_str")]
    pub output_network: Option<FirewallAddressListName>,
    /// Inactive reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// Output redistribute reported by `RouterOS`.
    #[serde(rename = "output.redistribute", deserialize_with = "crate::comma_list")]
    pub output_redistribute: Vec<String>,
    /// Router id reported by `RouterOS`.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub router_id: Option<IpAddr>,

    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Name of this bgp template.
    pub name: Option<String>,
    #[serde(rename = "as", deserialize_with = "crate::optional_from_str")]
    /// Autonomous system number configured for the BGP template.
    pub autonomous_system: Option<u32>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Routing table name.
    pub routing_table: Option<RoutingTableName>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this is the default row.
    pub default: Option<bool>,
}
