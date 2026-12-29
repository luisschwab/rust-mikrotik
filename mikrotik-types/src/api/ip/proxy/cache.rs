// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/ip/proxy/cache/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::IpPrefix;

/// Cache policy decision; these rules do not describe stored cache objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyCacheAction {
    /// Permit the matching response to be cached.
    Allow,
    /// Do not cache the matching response.
    Deny,
}

/// Response row from `/ip/proxy/cache/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ProxyCacheRule {
    /// Internal cache policy ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Destination host pattern.
    pub dst_host: Option<String>,
    /// Destination address prefix matcher.
    pub dst_address: Option<IpPrefix>,
    /// Source address prefix matcher.
    pub src_address: Option<IpPrefix>,
    /// Destination port matcher, including ranges where supported.
    pub dst_port: Option<String>,
    /// Local proxy port matcher.
    pub local_port: Option<String>,
    /// HTTP method matcher.
    pub method: Option<String>,
    /// URL path matcher.
    pub path: Option<String>,
    /// Decision for matching requests.
    pub action: Option<ProxyCacheAction>,
    /// Number of matching requests.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub hits: Option<u64>,
    /// Whether the policy rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// User-supplied comment.
    pub comment: Option<String>,
}
