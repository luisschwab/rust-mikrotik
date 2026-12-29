// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bridge/filter/print`.

use alloc::string::String;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;
use crate::primitives::ip::IpPrefix;

/// Response row from `/interface/bridge/filter/print`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgeFilter {
    /// New priority assigned to matching frames.
    pub new_priority: Option<String>,
    /// Continue evaluating subsequent rules.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub passthrough: Option<bool>,
    /// Ethernet packet type to match.
    pub packet_type: Option<String>,
    /// Internal `RouterOS` rule ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rule chain, including user-defined chains.
    pub chain: Option<String>,
    /// Action taken when this rule matches.
    pub action: Option<String>,
    /// Whether matching packets are logged.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub log: Option<bool>,
    /// Prefix included in logged messages, including an explicitly empty prefix.
    pub log_prefix: Option<String>,
    /// Ethernet protocol selector, including named and numeric `EtherTypes`.
    pub mac_protocol: Option<String>,
    /// Matched IPv4 address or prefix.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub dst_address: Option<IpPrefix>,
    /// Optional rule comment.
    pub comment: Option<String>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` generated this rule.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether this rule is currently invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// Number of matched packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Number of matched bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
}
