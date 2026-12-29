// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/routing/filter/rule/print`, `/routing/filter/print`, `/routing/filter/select-rule/print`.

use alloc::string::String;
use core::fmt;
use core::str::FromStr;

use serde::Deserialize;
use serde::Serialize;

use crate::ParseError;
use crate::RouterOsId;
use crate::primitives::ip::IpHostOrPrefix;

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

/// A legacy routing filter matches a host or network, optionally prefixed with `!`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingFilterPrefix {
    /// Host or network selected by the rule.
    pub address: IpHostOrPrefix,
    /// Whether this rule excludes the selected address.
    pub negated: bool,
}

impl FromStr for RoutingFilterPrefix {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, negated) = value
            .strip_prefix('!')
            .map_or((value, false), |address| (address, true));
        Ok(Self {
            address: address.parse()?,
            negated,
        })
    }
}

impl fmt::Display for RoutingFilterPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.negated {
            f.write_str("!")?;
        }
        self.address.fmt(f)
    }
}

impl Serialize for RoutingFilterPrefix {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Response row from `RouterOS` 6 `/routing/filter/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingFilterV6 {
    /// BGP communities appended to the existing attributes.
    pub append_bgp_communities: Option<String>,
    /// Route type assigned when a rule matches.
    pub set_type: Option<String>,
    /// Number of local AS prepends.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub set_bgp_prepend: Option<u32>,
    /// BGP communities assigned by the rule.
    pub set_bgp_communities: Option<String>,
    /// AS path length matcher.
    pub bgp_as_path_length: Option<String>,
    /// BGP weight assigned by this rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub set_bgp_weight: Option<u32>,
    /// Comment assigned to the route.
    pub set_route_comment: Option<String>,
    /// Administrative distance assigned by this rule.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub set_distance: Option<u8>,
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
    pub prefix: Option<RoutingFilterPrefix>,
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
