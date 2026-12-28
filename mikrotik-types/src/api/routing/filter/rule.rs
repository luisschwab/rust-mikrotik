// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/filter/rule/print`, `/routing/filter/print`, `/routing/filter/select-rule/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;

/// Response row from `/routing/filter/rule/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingFilterRule {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Next row ID in the configured list order, when reported.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// Filter chain name.
    pub chain: Option<String>,
    /// Filter expression text.
    pub rule: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether dependencies currently make the rule inactive.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub inactive: Option<bool>,
}

/// Response row from `RouterOS` 6 `/routing/filter/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingFilterV6 {
    /// Explicit AS path prepended by this v6 rule in `RouterOS` syntax.
    pub set_bgp_prepend_path: Option<String>,
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Filter chain containing the rule.
    pub chain: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Decision or routing action.
    pub action: Option<String>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether this rule is disabled.
    pub disabled: Option<bool>,
    #[serde(deserialize_with = "crate::optional_bool")]
    /// Whether match conditions are inverted.
    pub invert_match: Option<bool>,
    #[serde(deserialize_with = "crate::optional_from_str")]
    /// Matched route prefix.
    pub prefix: Option<IpPrefix>,
    /// Prefix-length range in `RouterOS` syntax.
    pub prefix_length: Option<String>,
    /// Address family matched by this rule.
    pub address_family: Option<String>,
    /// Route protocol selector.
    pub protocol: Option<String>,
    /// Route distance selector.
    pub distance: Option<String>,
    /// Jump target chain.
    pub jump_target: Option<String>,
    /// BGP community selector.
    pub bgp_communities: Option<String>,
    /// BGP local preference set by the rule.
    pub set_bgp_local_pref: Option<String>,
    /// Routing mark set by the rule.
    pub set_routing_mark: Option<String>,
}

/// A `/routing/filter/select-rule/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingFilterSelectRule {
    /// Filter chain whose matching routes form the selected set.
    pub do_where: Option<String>,
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Selection rule chain.
    pub chain: Option<String>,
    /// Number of prefixes to take from the selected set.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub do_take: Option<u32>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Administrator comment.
    pub comment: Option<String>,
}
