// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/proxy/access/print`, `/ip/proxy/direct/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// Response row from `/ip/proxy/access/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ProxyAccess {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rule action.
    pub action: Option<String>,
    /// Redirect destination or other action-specific data.
    pub action_data: Option<String>,
    /// Redirect target returned separately by `RouterOS` v6 for a denied request.
    pub redirect_to: Option<String>,
    /// Destination address or range.
    pub dst_address: Option<String>,
    /// Destination hostname pattern.
    pub dst_host: Option<String>,
    /// Destination port or range.
    pub dst_port: Option<String>,
    /// Local proxy port or range.
    pub local_port: Option<String>,
    /// HTTP method constraint.
    pub method: Option<String>,
    /// HTTP path constraint.
    pub path: Option<String>,
    /// Source address or range.
    pub src_address: Option<String>,
    /// Number of rule hits.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hits: Option<u64>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}

/// Response row from `/ip/proxy/direct/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ProxyDirectRule {
    /// Internal `RouterOS` row ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Matching destination host pattern.
    pub dst_host: Option<String>,
    /// Matching destination address or prefix.
    pub dst_address: Option<String>,
    /// Matching source address or prefix.
    pub src_address: Option<String>,
    /// Destination port matcher.
    pub dst_port: Option<String>,
    /// Local port matcher.
    pub local_port: Option<String>,
    /// HTTP method matcher.
    pub method: Option<String>,
    /// URL path matcher.
    pub path: Option<String>,
    /// Proxy action.
    pub action: Option<String>,
    /// Number of rule matches.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hits: Option<u64>,
    /// Whether the rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
