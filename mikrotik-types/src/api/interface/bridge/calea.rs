// SPDX-License-Identifier: MIT OR Apache-2.0

//! Types for `/interface/bridge/calea/print`.

use alloc::string::String;
use core::net::IpAddr;

use serde::Deserialize;
use serde::Serialize;

use crate::RouterOsId;

/// A configured `/interface/bridge/calea/print` rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgeCaleaRule {
    /// Whether matching packets are logged.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub log: Option<bool>,
    /// Prefix included in logged messages, including an explicitly empty value.
    pub log_prefix: Option<String>,
    /// Internal `RouterOS` rule ID.
    #[serde(rename = ".id", deserialize_with = "crate::optional_from_str")]
    pub id: Option<RouterOsId>,
    /// Rule action, preserved as wire text until all action values are exercised.
    pub action: Option<String>,
    /// Number of matched bytes.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub bytes: Option<u64>,
    /// Rule chain.
    pub chain: Option<String>,
    /// User-supplied comment.
    pub comment: Option<String>,
    /// Destination address matcher in `RouterOS` wire syntax.
    pub dst_address: Option<String>,
    /// Destination port matcher, including ranges where configured.
    pub dst_port: Option<String>,
    /// Whether this rule is disabled.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub disabled: Option<bool>,
    /// Whether `RouterOS` created this rule.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub dynamic: Option<bool>,
    /// Whether the rule is invalid.
    #[serde(deserialize_with = "crate::optional_bool")]
    pub invalid: Option<bool>,
    /// IP protocol matched within the Ethernet frame.
    pub ip_protocol: Option<String>,
    /// Ethernet protocol matcher.
    pub mac_protocol: Option<String>,
    /// Number of matched packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub packets: Option<u64>,
    /// Address receiving mirrored packets.
    pub sniff_target: Option<IpAddr>,
    /// UDP port receiving mirrored packets.
    #[serde(deserialize_with = "crate::optional_from_str")]
    pub sniff_target_port: Option<u16>,
    /// Source address matcher in `RouterOS` wire syntax.
    pub src_address: Option<String>,
}
