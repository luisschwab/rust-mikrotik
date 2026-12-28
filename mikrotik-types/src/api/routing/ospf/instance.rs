// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/ospf/instance/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/routing/ospf/instance/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingOspfInstance {
    /// `RouterOS` `.id` field.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Domain tag used when redistributing routes.
    #[serde(rename = "domain-tag", deserialize_with = "crate::optional_from_str")]
    pub domain_tag: Option<u32>,
    /// User-supplied comment.
    #[serde(rename = "comment")]
    pub comment: Option<String>,
    /// Whether the instance cannot currently participate in routing.
    #[serde(rename = "inactive", deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
    /// OSPF protocol version.
    #[serde(rename = "version", deserialize_with = "crate::optional_from_str")]
    pub version: Option<u8>,
    /// VRF assigned to this instance.
    #[serde(rename = "vrf")]
    pub vrf: Option<String>,
    /// `RouterOS` `default` field.
    #[serde(rename = "default", deserialize_with = "crate::optional_bool")]
    pub default: Option<bool>,
    /// `RouterOS` `disabled` field.
    #[serde(rename = "disabled", deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// `RouterOS` `distribute-default` field.
    #[serde(rename = "distribute-default")]
    pub distribute_default: Option<String>,
    /// `RouterOS` `in-filter` field.
    #[serde(rename = "in-filter")]
    pub in_filter: Option<String>,
    /// `RouterOS` `metric-bgp` field.
    #[serde(rename = "metric-bgp")]
    pub metric_bgp: Option<String>,
    /// `RouterOS` `metric-connected` field.
    #[serde(rename = "metric-connected")]
    pub metric_connected: Option<String>,
    /// `RouterOS` `metric-default` field.
    #[serde(rename = "metric-default")]
    pub metric_default: Option<String>,
    /// `RouterOS` `metric-other-ospf` field.
    #[serde(rename = "metric-other-ospf")]
    pub metric_other_ospf: Option<String>,
    /// `RouterOS` `metric-rip` field.
    #[serde(rename = "metric-rip")]
    pub metric_rip: Option<String>,
    /// `RouterOS` `metric-static` field.
    #[serde(rename = "metric-static")]
    pub metric_static: Option<String>,
    /// `RouterOS` `name` field.
    #[serde(rename = "name")]
    pub name: Option<String>,
    /// `RouterOS` `out-filter` field.
    #[serde(rename = "out-filter")]
    pub out_filter: Option<String>,
    /// `RouterOS` `redistribute-bgp` field.
    #[serde(rename = "redistribute-bgp")]
    pub redistribute_bgp: Option<String>,
    /// `RouterOS` `redistribute-connected` field.
    #[serde(rename = "redistribute-connected")]
    pub redistribute_connected: Option<String>,
    /// `RouterOS` `redistribute-other-ospf` field.
    #[serde(rename = "redistribute-other-ospf")]
    pub redistribute_other_ospf: Option<String>,
    /// `RouterOS` `redistribute-rip` field.
    #[serde(rename = "redistribute-rip")]
    pub redistribute_rip: Option<String>,
    /// `RouterOS` `redistribute-static` field.
    #[serde(rename = "redistribute-static")]
    pub redistribute_static: Option<String>,
    /// `RouterOS` `router-id` field.
    #[serde(rename = "router-id")]
    pub router_id: Option<String>,
    /// `RouterOS` `state` field.
    #[serde(rename = "state")]
    pub state: Option<String>,
}
