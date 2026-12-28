// SPDX-License-Identifier: MIT OR Apache-2.0

//! Response types for the `/routing` menu family.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;

/// Response row from `/routing/filter/num-list/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingFilterNumList {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Ordering reference returned in API `.nextid` metadata, including after a move.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// List name referenced by routing filters.
    pub list: Option<String>,
    /// Number or number range in the original `RouterOS` syntax.
    pub range: Option<String>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// Response row from `RouterOS` 6 `/routing/prefix-lists/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingPrefixListV6 {
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    /// Internal `RouterOS` row ID.
    pub id: Option<RouterOsId>,
    /// Prefix-list chain containing the rule.
    pub chain: Option<String>,
    /// Administrator comment.
    pub comment: Option<String>,
    /// Decision for a matching prefix.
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
    /// Metric set for matching routes.
    pub set_metric: Option<String>,
}

/// A `/routing/filter/community-list/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingCommunityList {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Ordering reference returned in API `.nextid` metadata, including after a move.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// List name.
    pub list: Option<String>,
    /// Alternative regular expression; configuring it replaces the community expression.
    pub regexp: Option<String>,
    /// Standard community expression.
    pub communities: Option<String>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// A `/routing/filter/community-large-list/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingLargeCommunityList {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Ordering reference returned in API `.nextid` metadata, including after a move.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// List name.
    pub list: Option<String>,
    /// Alternative regular expression; configuring it replaces the community expression.
    pub regexp: Option<String>,
    /// Large-community expression.
    pub communities: Option<String>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// A `/routing/filter/community-ext-list/print` row.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RoutingExtendedCommunityList {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Ordering reference returned in API `.nextid` metadata, including after a move.
    #[serde(rename = ".nextid", deserialize_with = "crate::optional_from_str")]
    pub next_id: Option<RouterOsId>,
    /// List name.
    pub list: Option<String>,
    /// Alternative regular expression; configuring it replaces the community expression.
    pub regexp: Option<String>,
    /// Extended-community expression.
    pub communities: Option<String>,
    /// Whether this entry is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
